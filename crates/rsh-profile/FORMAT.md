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
  flows/<name>.yaml                 one state machine per file
  blobs/<sha256>                    bodies and static assets, named by the SHA-256 of their bytes
  handlers/<id>.wasm                optional scripted handlers
  vuln-packs/<pack-id>/pack.yaml    one directory per vulnerability pack
  vuln-packs/<pack-id>/routes/<name>.yaml
  vuln-packs/<pack-id>/flows/<name>.yaml
```

- Any other path is refused (`unexpected file in bundle layout`). Names starting with `.` are
  ignored by the directory reader. Symbolic links are refused. Depth is at most 3.
- `<name>` of route and flow files is free (`[A-Za-z0-9._-]`, `.yaml`). `<id>` of handlers and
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
  measured:                      # optional: result of the last differential run
    { tool_parity: 0.97, byte_parity: 0.93, detector_hits: 0, run: diff-1 }
encoders: { <name>: EncoderSpec }            # §6.4
variables: { <name>: VariableSpec }          # §5
texts: { <id>: Template }                    # §9
latency: { default: <class>, classes: { <class>: Distribution } }   # §7.6
layers: [ LayerSpec ]                        # §7.1
credentials: [ CredentialSpec ]              # §7.5
honeytokens: [ { id, kind, description? } ]  # §8.3
miss: { fallback: <route-id> }               # §7.4
limits: { max_inspect_body, max_render_bytes, max_reflect_bytes, max_fields, max_headers, max_eval_depth }
```

**Gate.** `GateStatus` is `NotMeasured` without `measured`, `Passed` when every measured value
meets its threshold (parities ≥, counts ≤, required booleans true), else `Failed(reasons)`.
`LoadOptions::require_gate_pass` refuses bundles that have not passed.

**Limits** (defaults): body bytes inspected by matchers 64 KiB; rendered output 16 MiB;
reflected request value 8 KiB (before encoding); parsed fields (query, form, cookies) 256;
headers inspected 256; variable evaluation depth 32. Near misses reported: 8.

## 4. Routes: `routes/*.yaml`, `vuln-packs/<id>/routes/*.yaml`

```yaml
routes:
  - id: login-page                 # unique across the bundle
    layer: webserver               # required when the profile declares more than one layer
    match: { exact: { method: GET, target: /login.html } }   # §7.2
    when: Condition                # optional, §4.2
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
| `exact_rendered` | `{ method: ByteLit, target: Template }` | as `exact`, with a target rendered once per decoy when the runtime is instantiated. The template may read persona facts only (`${fact.canonical_host}`); a fact the decoy lacks refuses instantiation. For absolute-form (`http://host/…`) and authority-form (`host:port`) targets that name the decoy's own host |
| `parametric` | `{ method?: BytesMatch, path: Pattern, normalise?: [step], case_insensitive?: bool, query?: BytesMatch }` | the path (target before `?`, after the authority in absolute-form) matches the pattern after the normalisation steps; `query` matches the raw query (empty when absent) |
| `class` | `{ validated: bool, validation?: string }` | selected by `when` (required). Only `validated: true` rules answer; others only ever provide a degraded answer to a miss |

**Path patterns**: `/`-separated literal segments; `{name}` captures one whole segment;
`prefix{name}suffix` captures the middle of a segment (non-empty); a trailing `{name*}` captures
the remaining segments (at least one, possibly empty), joined by `/`. Parameter names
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
| `header_order` | `{ names: [ByteLit], mode?: exact\|prefix\|subsequence, case_sensitive?: bool }` | header names in arrival order are exactly / start with / contain in order the listed names |
| `header_count` | Range | number of header lines |
| `body` | `{ length?: Range, content?: BytesMatch }` | `length` uses the length the engine declared or observed; `content` the inspected prefix (≤ `max_inspect_body`) |
| `field` | `{ from: query\|form\|cookie\|param, name: ByteLit, present?: bool, value?: BytesMatch }` | first value of a query parameter, `application/x-www-form-urlencoded` field (percent-decoded, `+` as space), cookie, or path parameter |
| `tls` | `bool` | the connection is TLS |
| `sni` | BytesMatch | server name from the TLS handshake |
| `anomaly` | string | the engine reported this parser anomaly (`bare-lf`, …) |
| `flow_state` | `{ flow, in: [state] }` | current state of the flow instance |
| `flow_var` | `{ flow, var, int?: Range, text?: BytesMatch }` | value of a flow variable |
| `auth` | `{ state: none\|accepted\|rejected, extractor?: id }` | verdict of the auth policy on credentials extracted from this request (§7.5): `none` no credential; `accepted` at least one accepted; `rejected` at least one and none accepted |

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
  `chunked: { sizes: [n…], rest: n, upper: bool, width: n, trailers: [header…] }` sends the body
  in chunks of the listed sizes, then chunks of `rest` (0: the remainder in one chunk), sizes in
  hex (upper-case if `upper`, zero-padded to `width` ≤ 32), a `0` chunk, the trailers and CRLF.
  Chunk lines always use CRLF.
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

## 5. Variables

Declared in `profile.yaml` (`variables`), `pack.yaml` (`variables`), routes (`vars`) and text
documents. Exactly one generator per variable, plus `scope`:

| generator | form | value |
|---|---|---|
| `literal` | ByteLit | constant |
| `fact` | `host.name` | persona fact by dotted path (string, number or bool) |
| `template` | Template | rendered template |
| `clock` | `{ format: TimeFormat, offset_secs?: i64 }` | current time from `Env` |
| `file_time` | `{ from: TimeSource, format: TimeFormat }` | a fixed point in time |
| `uptime` | `{ boot: TimeSource, unit?: TimeUnit, number?: NumberFormat }` | now − boot |
| `random` | `{ chars: { length, alphabet } }`, `{ guid: { upper?, braces?, compact?, version4?: true } }`, `{ hex: { bytes, upper? } }`, `{ base64: { bytes, url_safe?, pad?: true } }`, `{ integer: { min, max, number? } }` | randomness from `Env`; lengths 1…4096 |
| `counter` | `{ start?: 0, step?: 1, scope: session\|actor\|decoy, number? }` | `start + (n−1)·step` for the n-th response that uses it within the scope |
| `reflect` | `{ part: <request source>, encode?: [encoder], max_len?, default?: ByteLit }` | a request part (same names as `${req.…}`), truncated to `max_len`, encoded in order |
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
| `req.header.<Name>` | first header value, name case-insensitive |
| `req.query.<n>`, `req.form.<n>`, `req.cookie.<n>` | first field value (decoded); the name may contain dots |
| `req.peer_ip`, `req.peer_port`, `req.local_ip`, `req.local_port`, `req.sni` | connection |
| `param.<name>` | parametric route parameter |
| `flow.<flow>.state`, `flow.<flow>.vars.<var>` | flow instance (after this request's transitions) |
| `auth.username`, `auth.domain`, `auth.principal` | first extracted credential / accepted principal |
| `honeytoken.<id>` | honeytoken value (§8.3) |
| `body.length` | rendered body length (status, headers, trailers only) |
| `in.<name>` | caller input (text templates only) |

Request-derived values are truncated to `max_reflect_bytes` before filters.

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

### 7.2 Order within a layer

1. **Exact**: routes whose (method, target) equal the request's raw bytes (`exact`, and
   `exact_rendered` with its rendered target); their `when` is evaluated in order.
2. **Parametric**: in order; key, then `when`.
3. **Class**: in order; the first validated rule whose `when` holds answers. The first
   unvalidated rule whose `when` holds is remembered as the degraded answer.

"In order" is: enabled vuln-pack routes first, then higher `priority`, then declaration order
(files in path order, routes in file order). Exact and parametric routes whose key matched but
whose `when` failed are reported as near misses.

### 7.3 Answer

The answer's annotations carry the route id, `source` (`exact` for exact and parametric
tiers, `class`, or `degraded`), tier, layer, parameters, vuln pack and stage, signature (route
`signature`, else the pack's), hand-off, honeytokens emitted, flow state changes, credential
attempts, handler, evidence.

### 7.4 Misses

When nothing answers exactly or by a validated class rule, the outcome is a `Miss` with a
reason (`no_layer`, `no_route`, `unvalidated_class`, `handler_unavailable`, `handler_failed`,
`render_failed`, `state_unavailable`), the layer, near misses, credential attempts, and the
nearest degraded answer: the remembered unvalidated class rule, else the `fallback` of the
first layer that answered, else the `fallback` of the layer where the search stopped, else
`miss.fallback`. When the selected route fails (handler, render, state), the degraded answer is
its layer's `fallback`, else `miss.fallback`. Fallbacks must be profile routes. A degraded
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
- `body: drain`: the body is read by its framing and discarded; the route's `connection`
  applies once it is gone (a `close` route closes after the body, or when the body timeout of
  the connection policy fires).
- `body: ignore`: the body is not read; a `close` route closes at once, a `keep_alive` one
  parses what follows the head as the next request.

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
- A route's `events` are applied in order. For each, the first transition with that `on`, a
  matching `from` and a true `guard` fires; guards see the effects of earlier events of the same
  request. `set` templates see the state before the request. Events with no applicable
  transition are reported as `ignored`. Responses render after all transitions.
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
(`Runtime::render_text`). The same language is available without a bundle through
`TextTemplates::from_yaml`, whose document has `encoders`, `variables` and `templates`.

## 10. Handlers

A route with `response.handler` calls `HandlerHost::call` with the handler name and module
bytes (as verified by the manifest), the route, the request view, connection, facts, flow
instances, parameters and the route's `config`. It returns a status line (or none), headers,
body, framing and connection disposition. Without a host, or when it fails, the request is a
`Miss`.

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
