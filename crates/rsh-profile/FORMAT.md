# Profile bundle format `rsh-profile/1`

A profile bundle is the compiled, replayable description of one product build: what it answers,
byte for byte, to what. It is produced by the profile compiler from lab captures and read by the
Replica runtime (`rsh-profile`). This document is the reference for both sides.

The format is designed to be generated and diffed: plain YAML, one concern per file, bodies
stored once by content hash, deterministic manifest.

A complete, working example lives in `tests/fixtures/illustrative-gateway/` (fictional product,
marked UNVERIFIED).

## 1. Layout

```text
<bundle>/
  profile.yaml                      required  identity, source, policy, variables, layers…
  manifest.yaml                     required by default; integrity of every other file
  signature.yaml                    optional  detached signature over manifest.yaml
  coverage.yaml                     optional  compiler report, exposed as opaque data
  routes/<name>.yaml                profile routes (any number of files)
  interim/<name>.yaml               optional  interim (1xx) responses of routes (§7.8)
  flows/<name>.yaml                 one state machine per file
  blobs/<sha256>                    bodies and static assets, named by the SHA-256 of their bytes
  handlers/<id>.wasm                optional scripted handlers
  vuln-packs/<pack-id>/pack.yaml    one directory per vulnerability pack
  vuln-packs/<pack-id>/routes/<name>.yaml
  vuln-packs/<pack-id>/flows/<name>.yaml
```

- Any other path is refused (`unexpected file in bundle layout`). Names starting with `.` are
  ignored by the directory reader. Symbolic links are refused. Depth is at most 3.
- `<name>` of route, interim and flow files is free (`[A-Za-z0-9._-]`, `.yaml`). `<id>` of handlers and
  packs follows the identifier rule below.
- `blobs/<sha256>`: 64 lower-case hex digits; the content must hash to the name.
- Default size limits (configurable through `LoadOptions`): YAML file 4 MiB, other file 64 MiB,
  bundle 1 GiB, 100 000 files, compiled regular expressions 1 MiB.

Identifiers (profile, route, flow, layer, pack, honeytoken, extractor, latency class, text,
seeded content, handler, signature): `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`.
Names (variables, encoders, flow states, flow variables, events): `[A-Za-z_][A-Za-z0-9_-]{0,127}`.

## 2. YAML conventions

- UTF-8 YAML 1.2 subset as read by `serde_yaml_ng`. Every map **refuses unknown fields**.
- **Enums** are written as a plain string for unit variants (`connection: close`) and as a
  single-key map otherwise (`connection: { hang: { max_ms: 1500 } }`). YAML tags (`!hang`) are
  not used. `rsh_profile::spec::{from_yaml, to_yaml}` read and write this form.
- **Byte literals** (`ByteLit`): a string (its UTF-8 bytes), or `{ hex: "…" }`, or
  `{ base64: "…" }` for bytes that are not text. Used wherever exact bytes matter (methods,
  targets, header names, matcher operands, literal bodies).
- **Templates** (`TemplateSource`): a string interpreted as a template (§6), or `{ hex }` /
  `{ base64 }` (literal bytes, no interpolation), or a sequence of these concatenated
  (`[ "a", { hex: "00" }, "${x}" ]`; `{ parts: [...] }` is the same).
- Errors are reported as `file: yaml.path (line L, column C): message`, for example
  `routes/kernel.yaml: routes[0].prioritty (line 9, column 5): unknown field `prioritty``.
  Validation continues after the first error; every error is reported at once.

## 3. `profile.yaml`

```yaml
format: rsh-profile/1            # required, exact
id: illustrative-gateway         # identifier
product:
  vendor: Illustrative Systems
  name: Demo Gateway
  version: "4.2.1"
  build: "4.2.1-1187"            # required; vuln packs are checked against it
  platform: appliance            # optional
source:
  reference: lab/illustrative-gateway-4.2.1   # reference installation
  captured: "2026-01-15"         # YYYY-MM-DD
  corpus: [corpus-illustrative-1]
  compiler: hand-written         # optional
surfaces:                        # ports the product exposes (engines read this)
  - { proto: https, ports: [443], tls: true, tls_persona: illustrative-tls, options: {} }
connection_policy: { … }         # opaque JSON-like value, passed through to the engines
fidelity_gate:
  tool_parity: 0.95              # thresholds, 0..1
  byte_parity: 0.90
  detector_hits: 0
  consistency_contradictions: 0
  fingerprints_equal: false
  timing_test: false
  held_out_parity: 1.0           # optional: share of the held-out probes that must match; 0 = not required
  measured:                      # optional: what the lab measured over this content (below)
    at: "2026-01-20T00:00:00Z"   # RFC 3339
    by: rsh-lab 0.1.0            # the tool and version that measured
    content_sha256: "…64 hex…"   # the content that was measured
    references:                  # what it was compared against
      - { id: lab/illustrative-gateway-4.2.1, variant: a, version: "4.2.1", image: "name@sha256:…", captured: "2026-01-15T00:00:00Z" }
    tls_personas:                # the TLS personas the replica served, when TLS was measured
      - { name: illustrative/4.2.1, sha256: "…64 hex, of the persona file…" }
    corpus:
      - { set: corpus-illustrative, version: 1, sha256: "…", probes: 100, replayed: 100, passed: 93, repetitions: 5 }
    held_out:                    # sets the compiler never saw (the `generalisation` check)
      - { set: corpus-held-out, version: 1, sha256: "…", probes: 40, replayed: 40, passed: 31, repetitions: 5 }
    checks:                      # one entry per check; a missing one is not measured
      bytes: { state: passed, value: 0.93, detail: "93/100 probes byte-identical" }
      timing: { state: not_measured, detail: "response times were not measured" }
    not_measured: [ "1 probe(s) over tls not replayed" ]   # everything left out, in words
encoders: { <name>: EncoderSpec }            # §6.4
variables: { <name>: VariableSpec }          # §5
texts: { <id>: Template }                    # §9
latency: { default: <class>, classes: { <class>: Distribution } }   # §7.6
layers: [ LayerSpec ]                        # §7.1
credentials: [ CredentialSpec ]              # §7.5
honeytokens: [ { id, kind, description? } ]  # §8.3
miss: { fallback: <route-id>, tls_fallback: <route-id> }   # §7.4; `tls_fallback` optional
canonical: CanonicalSpec                     # optional: spellings of one target, §7.2.1
head_as_get: false                           # true: a HEAD no route answers is answered by the
                                             # route a GET selects. No HEAD answer ever has a body.
limits: { max_inspect_body, max_render_bytes, max_reflect_bytes, max_fields, max_headers, max_eval_depth,
          max_state_retries, max_auth_exchanges, max_auth_token_bytes,
          max_handler_effects, max_handler_state_keys, max_handler_state_bytes,
          max_session_held_bytes }            # held by the engine per connection (default 8 MiB)
```

**Gate.** The checks are `tools`, `bytes`, `fingerprints`, `detectors`, `consistency`,
`timing` (docs/03 §10) and `generalisation`: byte parity over **held-out** probes, which the
compiler never saw, so that it measures what the profile does with requests it was not made
from and not what it remembers. Each record is `passed`, `failed`, `not_measured` or
`incomplete`, with a `value` (parity 0..1 for `bytes`, `tools` and `generalisation`, a count for
`detectors` and `consistency`).

A check passes only when **every probe of its sets was replayed**. `bytes`, `fingerprints`,
`consistency` and `timing` are judged over `corpus`, `generalisation` over `held_out`: a recorded
pass over a part of a set (`replayed` < `probes`) is `incomplete`, which is not a pass.

What was measured over TLS holds for the personas of `tls_personas` only: `name` is the one of
`surfaces[].tls_persona`, `sha256` the digest of the persona file served. A host that configures
TLS personas compares both (`GateReport::tls_personas`); the load itself does not, as it never
sees a persona.

A check that did not run is **not measured**, never passed. So is every check when:

- there is no `measured` block;
- `content_sha256` is not the digest of this content: SHA-256 over `path NUL sha256 LF` for every
  file except `manifest.yaml` and `signature.yaml`, sorted by path, with `profile.yaml` in its
  canonical form without `measured`. Editing a route, a blob or a threshold voids the
  measurement; editing a comment in `profile.yaml` does not.

A recorded `passed` is believed only when its numbers support it: `bytes` and
`generalisation` need `replayed > 0`, `passed ≤ replayed ≤ probes`, a `value` in 0..1 that is no
more than `passed / replayed`, and not below the threshold.

`Bundle::gate_status` judges the checks the bundle's own thresholds ask for: `detectors` and
`consistency` always, `bytes`, `tools` and `generalisation` when their threshold is above 0
(`held_out_parity` for the last), `fingerprints` and `timing` when the flag is set. `LoadOptions::require_gate_pass` refuses anything but `Passed`.
`Bundle::gate_verdict(&GatePolicy)` judges what the caller asks for, whatever the bundle
declares; `GatePolicy::default()` is every check with parity 100 % and no hit.
`Failed` means a required check failed, else `Incomplete` that one covered only part of its
probes, else `NotMeasured` that one did not run.

`record_gate(dir, measurement)` writes a measurement into a bundle directory: it refuses one whose
`content_sha256` is not that of the directory's content (it changed since it was loaded), rewrites `profile.yaml` in canonical form (comments are lost), removes
`signature.yaml` and rewrites `manifest.yaml`. Sign after measuring.

**Limits** (defaults): body bytes inspected by matchers 64 KiB; rendered output 16 MiB;
reflected request value 8 KiB (before encoding); parsed fields (query, form, cookies) 256;
headers inspected 256; variable evaluation depth 32. Near misses reported: 8. Retries of a
flow commit after a conflict 4 (0 allowed); token exchanges in progress 4096; authentication
token or Digest header 16 KiB; effects of one handler answer (each list) 64; handler variables
per scope 256 and 64 KiB serialised.

## 4. Routes: `routes/*.yaml`, `vuln-packs/<id>/routes/*.yaml`

```yaml
routes:
  - id: login-page                 # unique across the bundle
    layer: webserver               # required when the profile declares more than one layer
    match: { exact: { method: GET, target: /login.html } }   # §7.2
    when: Condition                # optional, §4.2
    forms: [ FormSpec ]            # optional: the only request forms answered (§4.4)
    priority: 0                    # higher first within a tier
    latency: static                # latency class, default `latency.default`
    vars: { <name>: VariableSpec } # route-local variables (may use `param.*`)
    events: [ { flow: login, event: success } ]              # §8.1
    signature: sig.something       # attribution id reported with the answer
    stage: detect|trigger|outcome  # vuln-pack routes only (required there)
    handoff: false                 # report the pack hand-off with this answer
    evidence: capture-1#3          # capture reference (reported, not interpreted)
    before_body: { body: drain }   # optional: answer on the head, before the body (§7.7)
    response: ResponseSpec         # §4.3
```

### 4.1 Match keys

| key | form | semantics |
|---|---|---|
| `exact` | `{ method: ByteLit, target: ByteLit }` | raw method and raw request-target, byte for byte (no normalisation, query included) |
| `exact_rendered` | `{ method: ByteLit, target: Template }` | as `exact`, with a target rendered once per decoy when the runtime is instantiated. The template may read persona facts (`${fact.canonical_host}`) and the local address of the connection (`${req.local_ip}`, `${req.local_port}`, `${req.local_host}`: the IP, bracketed for IPv6); a target that reads the local address is rendered for each request instead. A fact the decoy lacks refuses instantiation. For absolute-form (`http://${req.local_host}/…`) and authority-form (`host:port`) targets that name the decoy's own host |
| `parametric` | `{ method?: BytesMatch, path: Pattern, normalise?: [step], case_insensitive?: bool, query?: BytesMatch }` | the path (target before `?`, after the authority in absolute-form) matches the pattern after the normalisation steps; `query` matches the raw query (empty when absent) |
| `class` | `{ validated: bool, validation?: string }` | selected by `when` (required). Only `validated: true` rules answer; others only ever provide a degraded answer to a miss |

**Path patterns**: `/`-separated literal segments; `{name}` captures one whole segment;
`prefix{name}suffix` captures the middle of a segment (non-empty); a segment may hold several
parameters separated by literals (`{name}.{ext}`, `v{major}_{minor}`): each captures up to the
next occurrence of the literal that follows it (leftmost split, every capture non-empty);
adjacent parameters are refused. A trailing `{name*}` captures the remaining segments (at least
one, possibly empty), joined by `/`. Parameter names
`[A-Za-z0-9_-]+`, unique per pattern. `case_insensitive` applies to literal parts only.
Captured values are the (normalised) bytes; templates read them as `${param.<name>}`.

**Normalisation steps** (applied in order): `percent_decode_unreserved` (decode `%XX` only
for ALPHA / DIGIT / `-._~`), `percent_decode` (every valid `%XX`), `uppercase_percent`,
`dot_segments` (RFC 3986 remove_dot_segments), `merge_slashes`, `backslash_to_slash`,
`lowercase` (ASCII).

### 4.2 Conditions

A condition is one single-key map (or a string for none). All byte comparisons are on raw bytes.

| condition | operand | true when |
|---|---|---|
| `all` / `any` | `[Condition]` | every / some (`all: []` is true, `any: []` is false) |
| `not` | `Condition` | negation |
| `always` | `bool` | constant |
| `method`, `target`, `path`, `query`, `version` | BytesMatch | on the raw method / target / path / query (empty when absent) / version token |
| `query_present` | `bool` | the target contains `?` |
| `header` | `{ name: ByteLit, name_case_sensitive?, present?: bool, value?: BytesMatch, occurrence?: any\|first\|last\|all, count?: Range }` | header lines with that name (ASCII case-insensitive unless `name_case_sensitive`); `value` applies to the chosen occurrences (`all` requires at least one) |
| `header_facts` | `{ name: ByteLit, equals: [ {literal: ByteLit} \| {fact: path} ], list?: bool }` | the first header of that name (without case) is exactly these pieces, one after the other; with `list`, it is a comma-separated list and one item (ASCII whitespace trimmed) is. Between 1 and 16 pieces. A fact the decoy does not have, or that is not a scalar, makes it false. Used to compare a validator the client sends back with what the decoy sends (`If-None-Match` with the `ETag`) |
| `header_order` | `{ names: [ByteLit], mode?: exact\|prefix\|subsequence, case_sensitive?: bool }` | header names in arrival order are exactly / start with / contain in order the listed names |
| `header_count` | Range | number of header lines |
| `byte_range` | `{ header: ByteLit, unit: string, length: u64, asks: [kind] }` | the first header of that name (without case) is `<unit>=` and one range, of one of the listed kinds against a body of `length` bytes: `closed` (`first-last`, both inside), `closed_past_end` (`last` past the end), `open` (`first-`), `suffix` (`-count`, no more than the body), `suffix_past_start` (`-count`, more), `unsatisfiable` (`first` past the end, or `-0`). A value that is not one range (several, `last` before `first`, other unit, longer than 256 bytes) is none of them. Which answer each kind gets is up to the routes |
| `body` | `{ length?: Range, content?: BytesMatch }` | `length` uses the length the engine declared or observed; `content` the inspected prefix (≤ `max_inspect_body`) |
| `field` | `{ from: query\|form\|cookie\|param, name: ByteLit, present?: bool, value?: BytesMatch, fact?: [path] }` | first value of a query parameter, `application/x-www-form-urlencoded` field (percent-decoded, `+` as space), cookie, or path parameter; `fact`: the value is, byte for byte, one of these persona facts (each a scalar or a list of scalars), which tells an account the decoy has from one it has not. A decoy without such a fact is refused at instantiation |
| `tls` | `bool` | the connection is TLS |
| `sni` | BytesMatch | server name from the TLS handshake |
| `anomaly` | string | the engine reported this parser anomaly (`bare-lf`, …): the engine's serde tag in kebab case (`anomaly_name`). Bytes it could not delimit as a request carry `unparseable`, the cause (`timeout`, `limit`, …) and the engine's anomalies |
| `flow_state` | `{ flow, in: [state] }` | current state of the flow instance |
| `flow_var` | `{ flow, var, int?: Range, text?: BytesMatch }` | value of a flow variable |
| `auth` | `{ state: none\|accepted\|rejected\|challenged\|failed, extractor?: id, failure?: malformed\|unsupported\|mismatch\|stale\|replayed }` | verdict of the auth policy on credentials extracted from this request (§7.5): `none` no credential; `accepted` at least one accepted; `rejected` at least one and none accepted; `challenged` a token exchange calls for another leg (`${auth.challenge}` holds it); `failed` a token or Digest response was malformed, out of sequence, stale or for another realm. `failure` (only with `state: failed`) narrows `failed` to one kind (§7.5) |
| `request_count` | `{ scope?: session\|actor\|decoy, min?, max? }` | the number of requests of the scope (session: the connection for HTTP/1), this one included, is in the range. Counters live in the `StateStore` (`count/requests`, scope TTL) and exist only for scopes some condition or `request_count(…)` template (§6.2) reads |

**BytesMatch** — every field that is set must hold:
`normalise: [step]` (applied first), `case_insensitive: bool` (ASCII, applies to `equals`,
`one_of`, `prefix`, `suffix`, `contains`), `equals`, `one_of: [ByteLit]`, `prefix`, `suffix`,
`contains` (ByteLit), `regex` (Rust `regex` syntax over bytes, linear time, size-limited; matched
against the normalised but **not** case-folded subject — use `(?i)`), `length: Range`.

**Range**: `{ min?: i64, max?: i64 }`, inclusive.

Flows named in conditions must be visible: profile documents see profile flows; pack documents
see profile flows and their own pack's flows.

### 4.3 Responses

Exactly one of `status`, `raw`, `handler`, `silent: true`.

```yaml
response:
  status: HTTP/1.1 200 OK          # Template: the raw status line, without line ending
  headers:                         # in order, exact casing, sent as written
    - [Content-Type, text/html]    # name: ByteLit, value: Template, separator ": "
    - { name: X-Powered-By, value: Demo, separator: ":" }
    - { raw: "X-Odd:   spacing" }  # whole line, Template
    - [Content-Length, "${body.length}"]
  body: BodySpec                   # optional
  framing: content_length          # content_length | close_delimited | none | { chunked: … }
  connection: keep_alive           # keep_alive | close | reset | { hang: { max_ms } }
  line_ending: crlf                # crlf | lf (status line, headers, blank line)
  send_body: true                  # false: compute the body (for body.length) but send none
```

- The runtime never adds headers: `Content-Length`, `Transfer-Encoding`, `Date`, `Connection`
  appear only if the template writes them. `${body.length}` (status, headers, trailers only) is
  the byte length of the rendered body.
- `framing`: `content_length` and `close_delimited` send the body as is; `none` sends no body;
  `chunked: { sizes: [n…], rest: n, tail: [n…], upper: bool, width: n, trailers: [header…] }`
  sends the body in chunks of the listed sizes, then chunks of `rest` (0: the remainder in one
  chunk), sizes in hex (upper-case if `upper`, zero-padded to `width` ≤ 32), a `0` chunk, the
  trailers and CRLF. `tail` lists the sizes of the last chunks, counted from the end of the body:
  `sizes` and `rest` split what comes before them, so the chunk before the tail grows with what
  is echoed into it. Chunk lines always use CRLF.
- `raw: BodySpec` sends the given bytes verbatim (whole wire answer, no head processing).
- `handler: { name: <id>, config: any }` delegates to `handlers/<name>.wasm` through the
  caller's `HandlerHost` (§10).
- `silent: true` sends nothing (combine with `connection: reset` or `close`).

**BodySpec** — exactly one source:

| field | meaning |
|---|---|
| `blob: <sha256>` | bytes of `blobs/<sha256>`; with `interpolate: true` the blob is a template; with `splices: [ { at, len, value: Template } ]` the byte ranges `[at, at+len)` are replaced (sorted, non-overlapping, inside the blob). `interpolate` and `splices` are exclusive |
| `text: Template` | inline template |
| `literal: ByteLit` | inline bytes |
| `seeded: <id>` | a pack's seeded content (pack routes only) |

`range: { header: ByteLit, unit: string }` (optional, beside the source; not with `encode`)
serves the one part of the body that header asks for: when its first value names bytes of the
rendered body (the kinds of `byte_range` other than `unsatisfiable`), the body is those bytes and
`${range.first}`, `${range.last}`, `${range.total}` and `${body.length}` describe them; otherwise
the body is whole and the `range.*` sources are empty. The template writes the status line and
`Content-Range`; a `byte_range` condition keeps the route to the requests it is right for.

`encode` (optional, beside the source) compresses the rendered body: `{ gzip: { level, mtime,
xfl, os, name? } }` writes one RFC 1952 member whose header fields are exactly those given
(`name` sets FLG.FNAME; no NUL), or `{ deflate: { level, zlib } }` a zlib stream (`zlib: true`)
or raw DEFLATE data. `level` is 0–10. Every field is required: the bytes of a real server's
compressed answer depend on them. `${body.length}` is the encoded length; the template writes
`Content-Encoding` itself. Static bodies are encoded once at load.

### 4.4 Request forms

What a server does with a request depends on more than its method and target: whether it keeps
the connection, and with which status, follows from the version, `Connection`, `Host`, `Expect`
and the body's framing and size. A route compiled from captures lists the forms it was captured
with; a request of another form is not answered by it, because what the server does with it was
never seen. It is a miss, answered by the profile's miss rule (§7.4) and recorded as one.

```yaml
forms:
  - { version: HTTP/1.1, host: name }                       # no Connection, no body
  - { version: HTTP/1.1, connection: close, host: name }
  - { version: HTTP/1.1, host: name, expect: 100-continue, body: { length: { min: 1, max: 1024 } } }
```

| field | meaning |
|---|---|
| `version` | the version token, byte for byte |
| `connection` | what the `Connection` headers ask of the connection: `close` when a token says so, else `keep-alive` when one does, else absent (no header, or only other options such as `te`) |
| `host` | `absent` (default), `empty`, `name`, `address` (an IP address), `other`, `repeated` |
| `expect` | the tokens of every `Expect` header, lower case, sorted, joined by `,`. Absent: the request has none |
| `body` | `none` (default), `{ length: { min, max? } }` (a declared `Content-Length` in that range), `chunked`, `other` (an unreadable or contradictory length, other transfer codings) |

A `Connection` or `Expect` value longer than 256 bytes is of no listed form. At most 1024 forms
per route. A route without `forms` answers any form.

**HTTP/2.** A request over HTTP/2 (version `HTTP/2`) also takes what a route says of HTTP/1.1 on
a connection that is kept: it is of a form whose version is `HTTP/1.1` and whose `connection` is
absent or `keep-alive` (with the same `host`, `expect` and `body`; a body sent without
`Content-Length` counts as one of its length), and a `version` condition that holds for
`HTTP/1.1` holds for it. This applies to every route: exact, parametric, class and the miss
answer. The engine drops the header fields HTTP/2 forbids (`Connection`, `Keep-Alive`,
`Proxy-Connection`, `Transfer-Encoding`, `Upgrade`) from the answer. Nothing about HTTP/2 was
captured: that a product answers it as it answers HTTP/1.1 is an assumption.

## 5. Variables

Declared in `profile.yaml` (`variables`), `pack.yaml` (`variables`), routes (`vars`) and text
documents. Exactly one generator per variable, plus `scope`:

A variable may also carry `reference: ByteLit`, the value the captured instance had. It is
rendered instead of a generated value only when the runtime is built with
`RuntimeDeps::with_reference_values`, which the lab does to compare a replica byte for byte with
the captures (a multipart boundary or the order of an `Allow` list is drawn once per server
instance: a decoy draws its own, the lab sees the captured one).

| generator | form | value |
|---|---|---|
| `literal` | ByteLit | constant |
| `fact` | `host.name` | persona fact by dotted path (string, number or bool) |
| `template` | Template | rendered template |
| `clock` | `{ format: TimeFormat, offset_secs?: i64 }` | current time from `Env` |
| `file_time` | `{ from: TimeSource, format: TimeFormat }` | a fixed point in time |
| `uptime` | `{ boot: TimeSource, unit?: TimeUnit, number?: NumberFormat }` | now − boot |
| `random` | `{ chars: { length, alphabet } }`, `{ guid: { upper?, braces?, compact?, version4?: true } }`, `{ hex: { bytes, upper? } }`, `{ base64: { bytes, url_safe?, pad?: true } }`, `{ integer: { min, max, number? } }`, `{ one_of: { values: [ByteLit], weights?: [u32] } }`, `{ chars_range: { min_length, max_length, alphabet } }`, `{ bytes: { min_length, max_length, encoding?: raw } }` | randomness from `Env`; lengths 1…4096 (see below for the last three) |
| `counter` | `{ start?: 0, step?: 1, scope: session\|actor\|decoy, number? }` | `start + (n−1)·step` for the n-th response that uses it within the scope |
| `reflect` | `{ part: <request source>, only?: regex, otherwise?: Template, encode?: [encoder], max_len?, default?: ByteLit }` | a request part (same names as `${req.…}`), truncated to `max_len`, encoded in order. With `only` (over bytes, anchored to the whole part) a part that does not match is treated as absent; `otherwise` is rendered, through the same encoders, when the part is absent or does not match (`default` is then unused) |
| `digest` | `{ algorithm: md5\|sha1\|sha256, of: Template, encoding?: hex\|hex_upper\|base64\|base64_url, truncate? }` | digest of a rendered template |
| `ext` | `{ kind, params }` | generator registered in `GeneratorRegistry` by the embedding application |

- **TimeFormat**: `http_date` (`Sun, 06 Nov 1994 08:49:37 GMT`), `rfc850`, `asctime`,
  `rfc3339` (UTC, `Z`), `{ unix: { unit?, number? } }`, `{ filetime: NumberFormat }` (100 ns
  since 1601-01-01), `{ pattern: { format: "<time crate format description v2>", utc_offset_secs } }`.
- **TimeSource**: `{ fact: path }` (Unix seconds or RFC 3339 string), `{ unix: i64 }`,
  `{ rfc3339: "…" }`. **TimeUnit**: `seconds` (default), `centiseconds`, `milliseconds`,
  `microseconds`, `nanoseconds`. **NumberFormat**: `{ base?: decimal|hex, upper?, width? }`.
- **Alphabets**: `digits`, `hex_lower`, `hex_upper`, `lower`, `upper`, `lower_alnum`,
  `upper_alnum`, `alnum`, `base64`, `base64_url`, `{ custom: "chars" }` (ASCII, no repeats).
- `random: { one_of: { values: [a, b, c], weights: [5, 1, 1] } }` picks one of 1…4096 values
  (ByteLit, each ≤ 4096 bytes), uniformly when `weights` is absent or empty, otherwise with
  probability `weight / sum` (one non-negative weight per value, sum > 0; a zero weight is never
  picked).
- `random: { chars_range: { min_length: 8, max_length: 12, alphabet: alnum } }` draws the length
  uniformly in `[min_length, max_length]`, then each character uniformly from the alphabet.
  `0 ≤ min_length ≤ max_length`, `1 ≤ max_length ≤ 4096`.
- `random: { bytes: { min_length: 16, max_length: 16, encoding: hex } }` draws that many random
  bytes (same length rule; the length counts raw bytes, before encoding) and writes them as
  `raw` (default: the bytes themselves), `hex`, `hex_upper`, `base64`, `base64_no_pad`,
  `base64_url` or `base64_url_no_pad` (RFC 4648 alphabets; `_no_pad` drops `=`).
- Every `random` form takes `scope` like any generator (`request` default) and is usable in
  profile, pack, route and text variables.
- **Scope** (`request` default): `request` values are generated once per response and shared by
  every use in it; `session`, `actor`, `decoy` values are generated once and kept in the
  `StateStore` (first writer wins, `put_if_absent`) for the scope's TTL. `counter` takes its
  scope from `counter.scope`.
- **Visibility**: route `vars` → the route's pack variables → profile variables. A route
  variable may read `param.*`; profile and pack variables may read the request, except where
  they are used from texts or seeded content (refused at load). Reference cycles are refused.

## 6. Templates

### 6.1 Syntax

`${ source | filter | filter:arg }` inserts a value; `$$` is a literal `$`; a `$` not followed by
`{` or `$` is literal. Expressions are at most 512 bytes. Absent values (missing header, absent
query) render as empty; a missing persona fact or an unresolvable honeytoken is an error.

### 6.2 Sources

| source | value |
|---|---|
| `<variable>` | a visible variable |
| `fact.<dotted.path>` | persona fact (scalar) |
| `req.method`, `req.target`, `req.path`, `req.query`, `req.version`, `req.body`, `req.host` | raw request parts (`req.body`: inspected prefix) |
| `req.host_name` | the `Host` value without its port (`a.example:8080` gives `a.example`) |
| `req.header.<Name>` | first header value, name case-insensitive |
| `req.query.<n>`, `req.form.<n>`, `req.cookie.<n>` | first field value (decoded); the name may contain dots |
| `req.xml.<name>` | the text of the first element `<name>…</name>` of the inspected body that has no child element (`<name>` written without attributes); entity references are not decoded; absent when there is none. An XML-RPC method name is `req.xml.methodName` |
| `req.peer_ip`, `req.peer_port`, `req.local_ip`, `req.local_port`, `req.local_host`, `req.sni` | connection (`req.local_host`: the local IP, bracketed for IPv6, as in a URI) |
| `param.<name>` | parametric route parameter |
| `flow.<flow>.state`, `flow.<flow>.vars.<var>` | flow instance (after this request's transitions) |
| `auth.username`, `auth.domain`, `auth.principal` | first extracted credential / accepted principal |
| `auth.challenge` | the token a token exchange answers with (raw bytes: write `${auth.challenge \| base64}`), or the fresh Digest nonce (already encoded) |
| `honeytoken.<id>` | honeytoken value (§8.3) |
| `body.length` | rendered body length (status, headers, trailers only) |
| `range.first`, `range.last`, `range.total` | the part being served by a body with `range` (§4.3): first and last byte and the length of the whole, in decimal (status, headers, trailers only) |
| `in.<name>` | caller input (text templates only) |
| `request_count(scope=session, offset=1, step=1, floor=…)` | `max(floor, offset + step × (n − 1))` in decimal, where n is the number of requests of the scope this one included (§4.2 `request_count`; the first request is n = 1). Arguments are optional `name=value` pairs separated by commas, in any order: `scope` (`session` default, `actor`, `decoy`), `offset` (i64, default 1), `step` (i64, default 1, may be negative), `floor` (i64, default none). No request in texts |

Request-derived values are truncated to `max_reflect_bytes` before filters.

`request_count(…)` makes the countdowns some servers write per connection: Apache's
`Keep-Alive: timeout=5, max=100` lowers `max` by one per request on the connection, so
`"timeout=5, max=${request_count(offset=100, step=-1, floor=0)}"` writes `max=100` on the
first request, `max=99` on the second, and so on down to `0`. Reading it makes the counter of
its scope exist (as an `auth` or `request_count` condition does); the counter is incremented
once per request, by `Runtime::respond`, or by `Runtime::check_head` when the request goes
through it. A value read from a variable is computed like any request-derived value (not
cached, `scope: request` recommended).

### 6.3 Filters

`html`, `url`, `json` (built-in encoders), any encoder declared in `encoders`, `upper`, `lower`
(ASCII), `hex`, `base64`, `base64url` (no padding), `trim` (ASCII whitespace), `truncate:N`
(bytes).

- `html`: `&` `<` `>` `"` `'` → `&amp;` `&lt;` `&gt;` `&quot;` `&#39;`.
- `url`: keep ALPHA / DIGIT / `-._~`, others `%XX` upper-case.
- `json`: JSON string escaping (no quotes added): `"` `\` and control characters. Invalid
  UTF-8 is replaced by U+FFFD before escaping.

### 6.4 Declared encoders

```yaml
encoders:
  xml_attr: { escape: { "&": "&amp;", "<": "&lt;", '"': "&quot;" } }   # single-byte keys
  form_url: { percent: { keep_alnum: true, keep: "-_.*", upper: true, space_as_plus: true } }
  js_string: { json: { ascii_only: true, escape_slash: true, upper: false, escape_html: false } }
```

Exactly one of `escape`, `percent`, `json`. Names must not shadow built-in filters.

## 7. Matching and answering

### 7.1 Layers

`layers` lists front ends outermost first (kernel driver, web server, framework…). Each has
`answers_when` (absent: answers everything that reaches it), `on_no_match: miss|next` and an
optional `fallback` route. Without `layers` there is one implicit layer `default`.

For a request, the first layer whose `answers_when` holds is searched. If nothing in it matches,
`on_no_match: next` continues with the following layers (each still gated by `answers_when`);
`miss` stops.

A layer may rewrite the HTTP answers of the layers behind it (a reverse proxy adding `Via`, a
framework removing `Server`):

```yaml
wrap:
  - when: Condition                # optional
    status: { min: 200, max: 299 } # optional, on the status code
    remove_headers: [Server]       # every occurrence, case-insensitive
    set_headers: [[Server, nginx]] # replaces the first of that name in place, drops the others; appended if absent
    prepend_headers: [ … ]         # before the first header
    append_headers: [[Via, 1.1 edge]]
```

When a route of layer *n* answers, the wraps of layers *n−1* … *0* apply in that order
(nearest first), each in the order listed, with templates that see the request and the flows
after this request's transitions. `set_headers` takes `[name, value]` pairs only. Wraps never
touch raw answers or bodies. A wrap on the innermost layer has no effect (warned at load).

### 7.2 Order within a layer

1. **Exact**: routes whose (method, target) equal the request's raw bytes (`exact`, and
   `exact_rendered` with its rendered target); their `when` is evaluated in order.
2. **Parametric**: in order; key, then `when`.
3. **Class**: in order; the first validated rule whose `when` holds answers. The first
   unvalidated rule whose `when` holds is remembered as the degraded answer.

A route with `forms` (§4.4) is passed over by a request of another form, like one whose `when`
does not hold.

"In order" is: enabled vuln-pack routes first, then higher `priority`, then declaration order
(files in path order, routes in file order). Exact and parametric routes whose key matched but
whose `when` failed are reported as near misses.

### 7.2.1 Other spellings of a target

```yaml
canonical:
  path: [percent_decode, merge_slashes, dot_segments]   # applied in this order
  absolute_form: true      # `http://host/a` is read as `/a`
  address_host: true       # a `Host` that is an IP address is served as a host name
```

A server treats some spellings of a target as one. A profile says which only when the
reference did; nothing is rewritten by default. Steps: `percent_decode_unreserved`
(`%41` is `A`), `percent_decode` (every well-formed escape; a decoded control character, `?`,
`#` or `%` refuses the spelling), `merge_slashes`, `dot_segments` (climbing above the root
refuses the spelling), `backslash_to_slash`, `lowercase`, `trailing_slash` (a final `/` does
not matter). A malformed escape refuses the spelling.

The request is matched as it was sent first. An exact or parametric match answers it. Otherwise
the canonical request (target rewritten, an address `Host` replaced by the persona fact
`canonical_host`, or `localhost`) is matched; an exact, parametric or class match of it answers,
else the result of the first match stands. The answer is rendered for the request as sent:
`${req.host}` and the other request sources see what the client wrote.

### 7.3 Answer

The answer's annotations carry the route id, `source` (`exact` for exact and parametric
tiers, `class`, or `degraded`), tier, layer, parameters, vuln pack and stage, signature (route
`signature`, else the pack's), hand-off, honeytokens emitted, flow state changes, credential
attempts, handler, evidence, the timing split (§7.6) and the tags a handler set (§10).

### 7.4 Misses

When nothing answers exactly or by a validated class rule, the outcome is a `Miss` with a
reason (`no_layer`, `no_route`, `unvalidated_class`, `uncaptured_form`, `handler_unavailable`,
`handler_failed`, `render_failed`, `state_unavailable`), the layer, near misses, credential attempts, and the
nearest degraded answer: the remembered unvalidated class rule, else the `fallback` of the
first layer that answered, else the `fallback` of the layer where the search stopped, else
`miss.fallback`. `uncaptured_form` names a route that would have answered had the request been
of one of its forms. The answer to a `HEAD`, degraded or not, is its head alone, whatever it was
made from: a `raw` answer is cut after its final head, and one without a status line is not sent
at all. When the selected route fails (handler, render, state), the degraded answer is
its layer's `fallback`, else `miss.fallback`. Over TLS `miss.tls_fallback`, when set, stands
in for `miss.fallback`: a server whose error page names its port or scheme has one page per
surface. Fallbacks must be profile routes. A degraded
answer applies its flow events like any answer.

### 7.5 Credentials

```yaml
credentials:
  - id: login-form
    when: Condition
    mechanism: form                       # reported as CapturedCredential.mechanism
    username: { form: username }          # form | query | header | cookie | json: <name>,
    password: { form: password }          #   or basic_username / basic_password
    domain: { header: X-Tenant }          # optional
    split_domain: none|backslash|at       # DOMAIN\user or user@domain
```

Every extractor whose `when` holds and that yields a username or a password produces a
`CapturedCredential` (password as text, or bytes when not UTF-8) and one call to the caller's
`AuthPolicy` with service `http`. This happens before route selection, for every request,
including misses. `json` reads a top-level string member of a JSON object body.

An extractor with `scheme` (and no `username`, `password` or `domain`) runs a
challenge–response scheme carried in a header:

```yaml
  - id: ntlm
    when: Condition
    mechanism: ntlm
    scheme: { token_exchange: { mechanism: ntlm|spnego, scheme: NTLM, header?: authorization, service?: http } }
  - id: digest
    mechanism: http-digest
    scheme:
      digest:
        realm: "${fact.realm}"            # facts and literals only
        scheme?: Digest
        header?: authorization
        algorithms: [md5, md5-sess, sha-256, sha-256-sess]
        nonce: { bytes: 32, encoding: hex|hex_upper|base64|base64_url, lifetime_secs: 300 }
        service?: http
```

- `token_exchange`: the header value is `<scheme> <base64 token>` (scheme without case, token
  ≤ `max_auth_token_bytes`). Each token is given to the caller's
  `rsh_base::TokenExchangeFactory` exchange of this connection (`ConnInfo::session_id`; one
  is started on the first leg, and again when the exchange in progress refuses a token, so a
  client that starts over is served). A leg that calls for another makes the extractor
  `challenged` with the server's token in `${auth.challenge}`; the last leg yields the
  exchange's credential and verdict (`accepted` / `rejected`); a refused or undecodable token,
  or no factory configured, is `failed`. At most `max_auth_exchanges` exchanges are kept, the
  oldest evicted first; `Runtime::end_session` drops a connection's.
- `digest`: whenever `when` holds, a fresh nonce (issue time and a keyed hash, so no state is
  kept per nonce) is offered as `${auth.challenge}` for the `WWW-Authenticate` template. A
  response must name the realm, an allowed algorithm (absent: MD5), `qop` absent or `auth`, the
  request target as `uri`, and a nonce this runtime issued within `lifetime_secs`; otherwise
  the extractor is `failed`. The credential is a `ChallengeResponse` (scheme
  `http-digest-<algorithm>`, challenge `realm:nonce:nc:cnonce:qop:method:uri`) and is
  accepted only when it verifies against `AuthPolicy::known_password(service, user)` and
  the policy then accepts that account. `userhash` is `failed`.

Digest options (all optional; absent, a Digest extractor behaves as above):

```yaml
      digest:
        ...
        qop: [none, auth, auth-int]                         # accepted forms; default [none, auth]
        nonce_count: { max_nonces: 4096, mode: increasing } # increasing (default) | sequential
```

- `qop` lists the accepted forms of a response: `none` (no `qop`, RFC 2069), `auth`,
  `auth-int`. Another form is `failed` (`unsupported`). `auth-int` digests the entity body
  (`HA2 = H(method:uri:H(body))`) and is verified only when the engine passed the whole body
  (`body.len() == body_length`), otherwise `failed` (`unsupported`); such a response is
  evaluated with the body, not by `check_head`. Its credential challenge has `:H(body)`
  appended (`realm:nonce:nc:cnonce:qop:method:uri:hbody`).
- `nonce_count` tracks the `nc` of each nonce in a table of at most `max_nonces` (1…100 000)
  nonces; past that, the nonce first tracked is forgotten (it is then accepted again from any
  count). Only responses with a `qop` carry `nc`; those must then have `nc` (1 to 8 hex digits,
  not zero) and `cnonce`, else `failed` (`malformed`). A count is used once the response passes
  the realm, target and nonce checks, whether or not the password verifies. `increasing`: a
  count greater than every count already used for the nonce is fresh; `sequential`: only the
  next one (the first is 1). Any other count is `failed` (`replayed`) and asks the policy
  nothing: answer it as the profile says with `auth: { state: failed, failure: replayed }`.
  The table belongs to the runtime instance (one decoy), in memory.

**Failure kinds** (`auth: { state: failed, failure: … }`): `malformed` (a token that does not
decode, an oversized or unparsable Digest header, a response missing `username`, `response`,
`nonce` or `uri`, a bad `nc`, a token the exchange refused); `unsupported` (an algorithm, `qop`
or `userhash` the profile does not accept, `auth-int` without the whole body, no token-exchange
factory configured); `mismatch` (another realm or request target, a nonce this runtime did not
issue); `stale` (an issued nonce older than `lifetime_secs`); `replayed` (§ above). A verdict
supplied with `failed` carries its own kind.

**External verdicts.** When the engine runs an exchange itself (an NTLM or Negotiate state
machine of its own), it hands the runtime its verdict for the request through
`rsh_profile::RequestExtras` (`Runtime::respond_with_extras`, `check_head_with_extras`,
`respond_after_head_with_extras`, `respond_before_body_with_extras`):

```rust
let extras = RequestExtras::new().with_verdict("ntlm", AuthVerdict::Decided { credential, decision });
// or AuthVerdict::Challenged { challenge: type2_token } / AuthVerdict::Failed { failure: AuthFailureSpec::Malformed }
```

Every extractor whose `when` holds and whose mechanism equals a supplied verdict's (ASCII case
ignored; the first verdict of a mechanism counts, at most 16 per request) takes that verdict
instead of reading its fields or stepping its token exchange, and the auth policy is not asked:
`Decided` records the credential and decision (`accepted` / `rejected`, `${auth.username}`,
`${auth.principal}`), `Challenged` makes it `challenged` with the given raw token as
`${auth.challenge}`, `Failed` makes it `failed` with the given kind. Digest extractors never
take verdicts. An extractor that only takes verdicts reads nothing from the request:

```yaml
  - id: ntlm-engine
    when: { header: { name: Authorization, value: { prefix: "NTLM ", case_insensitive: true } } }
    mechanism: ntlm
    scheme: { external: { mechanism?: ntlm } }   # default: the extractor's mechanism
```

Without a verdict for its mechanism it extracts nothing (`auth` stays `none` for it). The
plain methods pass no verdict, so profiles and engines that do not use them behave as before.

### 7.6 Latency

```yaml
latency:
  default: static
  classes:
    static: { fixed_us: 800 }
    login: { quantiles_us: [20000, 25000, 40000, 90000] }   # pick a segment, then uniform
    api: { histogram: { from_us: 1000, buckets: [ { upto_us: 2000, weight: 5 } ] } }
```

The plan carries `delay`, the target processing time; the caller pads its own time up to it.

A class may split an answer's timing:

```yaml
    download: { split: { first_byte: { fixed_us: 900 }, per_chunk: { quantiles_us: [200, 400, 900] }, last_byte: { fixed_us: 50 } } }
```

`delay` is then the first-byte time and `annotations.timing` holds `first_byte`, one
`chunk_gaps` entry per chunk after the first of a chunked body (from `per_chunk`, none when
absent) and `last_byte` (the pause before the terminating chunk, or before the body of other
framings; zero when absent). Splits do not nest. A handler may choose the class (§10).

### 7.7 Answers before the body

Some servers answer a request as soon as its head is complete, without waiting for its body
(a refused method, an `Expect: 100-continue` that is not honoured). A route with
`before_body` does so:

```yaml
before_body: { body: drain }   # drain (default) | ignore
```

- The caller asks `Runtime::respond_before_body` when a request head declaring a body (or
  `Expect: 100-continue`) is complete. Routes are selected as in §7.2 with an empty body
  (`body` conditions see length 0 and no content) and no credential (`auth` is `none`). When
  the selected route has `before_body`, it answers (credentials are extracted then);
  otherwise nothing happens and the complete request is answered later as usual. A
  `before_body` route also answers complete requests the usual way.
- `Runtime::check_head` is the variant whose selection sees credentials: it counts the request
  and evaluates every extractor whose `when` and fields read only the head (header and
  query fields, Basic, token exchanges, Digest), then answers when the selected route has
  `before_body`. Otherwise it returns a `HeadCheck` that `Runtime::respond_after_head` takes
  with the complete request: the request is not counted twice and no token is stepped twice.
- With `check_head`, interim responses of the selected route marked `before: body` (§7.8) are
  rendered on the head and returned by `HeadCheck::interim()`; the engine writes them before
  reading the body, and `respond_after_head` does not repeat them.
- `body: drain`: the body is read by its framing and discarded; the route's `connection`
  applies once it is gone (a `close` route closes after the body, or when the body timeout of
  the connection policy fires).
- `body: ignore`: the body is not read; a `close` route closes at once, a `keep_alive` one
  parses what follows the head as the next request.

### 7.8 Interim responses: `interim/*.yaml`

Interim (1xx) responses a route's answer is preceded by, such as `100 Continue` or `103 Early
Hints`, conditioned like routes. They are kept in their own files so that route documents do
not change:

```yaml
interim:
  - route: upload-form             # id of a profile or vuln-pack route (required)
    when: { header: { name: Expect, value: { equals: 100-continue, case_insensitive: true } } }
    before: body                   # answer (default) | body
    status: HTTP/1.1 100 Continue  # Template: raw status line, without line ending
    headers: []                    # as response headers (§4.3); optional
    line_ending: crlf              # crlf (default) | lf
    latency: think                 # optional latency class (§7.6); absent: no pause
```

- `route` must name a route of the bundle (`unknown route` otherwise). Entries of one route are
  considered in file path order, then list order; every entry whose `when` holds is sent, in
  that order. `when` is a condition (§4.2) evaluated like the route's own, in the route's scope
  (its pack's flows, its parameters); templates see the route's variables, `param.*`,
  `auth.*`, `request_count(…)`, flows as the request found them, but not `body.length` (an
  interim response has no body).
- `status` must render a status line whose code is 100…199 other than 101 (checked at load when
  it is a literal; a rendered one that is not makes the answer `render_failed`).
- `before: answer` entries are sent when the request is answered, before the answer
  (`ResponsePlan::interim`). `before: body` entries belong to the moment the head is complete:
  `Runtime::check_head` gives them for the route its selection finds (`HeadCheck::interim()`;
  `when` must not test the body), and the answer `respond_after_head` computes then carries
  no `before: body` entry (not even those of another route the complete request selects;
  stateful values drawn for them are shared with the answer); an answer computed
  without `check_head` (`respond`, `respond_before_body`, an early answer) carries them in
  `ResponsePlan::interim` with the others.
- Each one is a status line, its headers and an empty line, no body; the runtime adds nothing.
  `InterimResponse::delay` is the pause before it (sampled from `latency`), counted from the
  previous interim response or, for the first, from the end of the request (its head for
  `HeadCheck::interim()`). `ResponsePlan::delay` still counts from the end of the request;
  `ResponsePlan::delay_after_interim()` is what remains after the interim pauses.
  `ResponsePlan::wire_bytes()` is the interim responses followed by the answer.
- Wraps (§7.1) do not apply to interim responses.

## 8. Flows, packs, honeytokens

### 8.1 Flows: `flows/*.yaml`, `vuln-packs/<id>/flows/*.yaml`

```yaml
id: login
scope: actor                 # session | actor | decoy
initial: anonymous
ttl_secs: 86400              # optional storage TTL (default from DecoyConfig.state_ttls)
vars: { failures: { int: 0 }, user: { text: "" } }
states:
  anonymous: {}
  locked: { expires_after_secs: 300, then: anonymous, reset_on_expiry: [failures] }
transitions:
  - on: failure              # event name
    from: [anonymous]        # empty: any state
    guard: Condition         # optional
    to: locked               # optional: stay
    actions: [ { incr: { var: failures, by: 1 } }, { set: { var: user, value: Template } },
               { reset: failures }, reset_all ]
```

- Instances are keyed by decoy, profile and scope id (session id, actor id — the peer address
  when the caller attributes no actor —, or the decoy).
- On load, an instance whose state has expired moves to `then` (else `initial`), resetting the
  listed variables; repeated expiries are applied in one step.
- A route's `events` are applied in order, then those its handler raised (§10). For each, the
  first transition with that `on`, a matching `from` and a true `guard` fires; guards see the
  effects of earlier events of the same request. `set` templates see the state before the
  request. Events with no applicable transition are reported as `ignored`. Responses render
  after all transitions.
- Changed instances are written with `StateStore::compare_and_swap` against the value they
  were loaded from. When another request changed one in between, the instances not written
  yet are reloaded and the transitions and the answer evaluated again, up to
  `max_state_retries` times (the handler is not called again; values already drawn from
  stateful variables and honeytokens are kept); then the request is a `state_unavailable`
  miss.
- Every event a route names must have at least one transition (checked at load).

### 8.2 Vuln packs: `vuln-packs/<id>/pack.yaml`

```yaml
id: illustrative-traversal        # must equal the directory name
title: …
advisory: …                       # optional
cves: [CVE-…]
kev_added: "2026-02-01"           # optional
affected_builds: ["4.2.1-*"]      # exact build, or prefix when ending in `*`
fixed_builds: [ … ]
signature: { id, description?, attack: [T1190] }
outcome: { kind: file_read|info_disclosure|memory_disclosure|auth_bypass|session|command_execution|crash|other, description? }
handoff: { kind: vfs|cli|twin|dressed_twin, target?, params? }
variables: { … }                  # visible to the pack's routes, flows, seeded content
honeytokens: [ { id, kind, description? } ]
seeded_content:
  - { id, path: /vfs/path, body: BodySpec, metadata: any }
```

- Packs are off unless the decoy enables them (`DecoyConfig::enabled_packs`). Enabling a pack
  whose `affected_builds` do not include `product.build` is refused (`IncoherentPack`).
- Pack routes name a `stage`. The hand-off descriptor is reported with `outcome`-stage answers
  and with routes marked `handoff: true`.
- Seeded content is rendered without a request (`Runtime::seeded_files`) for the virtual
  filesystem, and by routes through `body: { seeded: <id> }`.

### 8.3 Honeytokens

`${honeytoken.<id>}` is resolved through the caller's `HoneytokenSource` with the decoy,
profile, pack, token id, kind and session. Values are memoised per response; the ids (not the
values) are reported in `annotations.honeytokens`. An unresolved token fails the render.

## 9. Texts

`profile.yaml` `texts` holds named templates for non-HTTP use (banners). They may use facts,
variables that do not depend on the request, and caller inputs `${in.<name>}`
(`Runtime::render_text`). A text (or seeded content) whose value depends only on persona facts
and literals is rendered once per runtime and cached. The same language is available without a bundle through
`TextTemplates::from_yaml`, whose document has `encoders`, `variables` and `templates`.

## 10. Handlers

A route with `response.handler` calls `HandlerHost::call_with_effects` (by default
`HandlerHost::call`) with the handler name and module bytes (as verified by the manifest), the
route, the request view, connection, facts, flow instances, parameters, the route's `config`
and the handler's own variables (`HandlerState`: one map per session and per actor, stored
under `handler/<name>`). It returns a status line (or none), headers, body, framing and
connection disposition. Without a host, or when it fails, the request is a `Miss`.

Its effects (each list at most `max_handler_effects`):

- `events`: flow events applied after the route's (§8.1); an unknown flow is reported as an
  ignored change.
- `honeytokens`: `mint { kind, placeholder }` resolves a token of `kind` (id
  `handler:<name>:<hex of placeholder>`) through the `HoneytokenSource` and substitutes it for
  every occurrence of the placeholder in headers and body (a `Content-Length` equal to the old
  body length is updated); an unresolved token fails the handler. `register { kind, value }`
  reports a value the handler planted itself (with the value).
- `mutations`: `set`, `delete`, `add` on the handler's variables, written after the flows with
  compare-and-swap; a mutation that would exceed `max_handler_state_keys` or
  `max_handler_state_bytes` is skipped.
- `latency_class`: a `latency.classes` name replacing the route's; unknown names are ignored.
- `tags`: labels reported in `annotations.tags`.

## 11. Integrity and signature

`manifest.yaml` lists every file except itself and `signature.yaml`, sorted by path (byte
order), one entry per line:

```yaml
format: rsh-profile-manifest/1
files:
  - { path: "blobs/1e66…", sha256: 1e66…, size: 180 }
```

Paths are JSON-quoted. `build_manifest` / `manifest_yaml` / `write_manifest` produce exactly
this text (leading comment lines are allowed and covered by the digest). The loader refuses
missing, unlisted and modified files. The bundle digest is the SHA-256 of the `manifest.yaml`
bytes.

`signature.yaml` — `{ algorithm, key_id, signature: <base64> }` — is a detached signature over
the bytes of `manifest.yaml`, checked by the caller's `SignatureVerifier`. Status:
`Absent`, `Unverified` (no verifier configured), `Verified`. A rejected signature refuses the
bundle; `LoadOptions::require_signature` refuses unsigned or unverifiable bundles.

## 12. Compatibility

`format` changes when a reader of the previous format would misread a new bundle. Additive,
optional fields do not change it, but unknown fields are refused, so readers must be at least
as new as the compiler.
