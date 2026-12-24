# rsh-attrib rule language (format version 1)

This file is the reference for the YAML files that `rsh-attrib` loads: **signatures** (what a
request means: vulnerability, stage, technique) and **tools** (who sent it). It also
documents the two other sources the attributor reads: **IDS alert records** and **scanner
templates**. Finally it covers how contributions combine and the limits.

Every example below is illustrative (rule R1). The only real rules in the crate are the tool
signatures of [`rules/tools.yaml`](rules/tools.yaml), written from recorded runs of the named
tools. Vulnerability signatures are written from lab captures of the vulnerable product and
the exploit, and live in vuln packs.

## 1. Files

```yaml
version: 1                 # required; only 1 is understood
pack: example-pack-x       # optional; default `pack` of every signature in this file
signatures: [ ... ]        # optional
tools: [ ... ]             # optional
```

* `Library::add_yaml(origin, text, &limits)` loads one file. `Library::add_dir(dir, &limits)`
  loads every regular `*.yaml` / `*.yml` file of a directory, sorted by name. It does not
  recurse or follow symbolic links, and it stops at the first file that fails (files loaded
  before it stay loaded).
* Loading is strict: unknown keys, wrong types, malformed conditions, invalid identifiers
  and duplicate identifiers (across every file of the library) are errors. Nothing is
  skipped silently. A file that fails leaves the library unchanged.
* Identifiers (`id` of signatures, tools, indicators, steps, packs) use
  `[A-Za-z0-9._:/-]`, at most 128 characters.

### Error format

`RuleError` carries the origin, line, column, rule identifier, path and message. Its
display form is:

```text
rules/x.yaml:14:9: rule `cve-2099-0001-check`: signatures[3].when.all[1]: invalid regex `(a`: unclosed group
```

The line and column come from the YAML parser for syntax, type and unknown-key errors. For
validation errors (a bad operator combination, for example), the line is the one that
holds the rule's `id:`. Errors found when compiling (literal or regex too large, condition
too deep) carry the rule identifier and the path inside the rule.

## 2. Signatures

```yaml
signatures:
  - id: example-cve-2099-0001-trigger      # required, unique
    title: ExampleGate traversal read      # optional
    description: ...                       # optional
    pack: example-pack-examplegate         # optional (file-level `pack` otherwise)
    protocol: http                         # optional; observation.protocol must equal it (case-insensitive)
    enabled: true                          # optional, default true; disabled rules load but never match
    when: <condition>                      # exactly one of `when` and `sequence`
    sequence: <sequence>
    yields:                                # required
      vulns: [CVE-2099-0001]               # CVE ids are normalised (cve_2099_0001 → CVE-2099-0001)
      product: ExampleGate                 # optional
      stage: trigger                       # check | trigger | payload_delivery | execution | interactive
      tool: example-dropper                # optional; names a tool (see §5)
      techniques: [T1190, T1059.004]       # ATT&CK ids, `T` + 4 digits (+ `.` + 3 digits)
      confidence: 0.9                      # required, in (0, 1]
      references: [https://example.invalid/advisory]
```

`yields` must name at least one of `vulns`, `techniques`, `tool` or `stage`.

**Pack certainty.** If a signature has a `pack` and the observation carries a route
annotation for that pack (`RouteAnnotation.pack`), a match is *certain*: confidence 1.0,
source `pack_signature`. The decoy itself served the vulnerable route, so the signature
(written from the lab capture of that exploit) cannot be a false positive. Without that
annotation the signature's own `confidence` is used (source `signature`).

## 3. Conditions

A condition is a mapping with exactly one of these keys:

| key | meaning |
|---|---|
| `all: [c, ...]` | every condition holds (non-empty list) |
| `any: [c, ...]` | at least one holds (non-empty list) |
| `not: c` | the condition does not hold |
| `at_least: {n: N, of: [c, ...]}` | at least `N` hold (`1 ≤ N ≤ len`) |
| `field: <name>` | a field condition (below) |

A **field condition** has `field`, optional `transforms`, optional `case_insensitive` and
**exactly one operator**. The numeric bounds `gt ge lt le eq` count as one operator and can
be combined into a range.

```yaml
{field: http.path, transforms: [url_decode_all, normalize_path], prefix: /eg-api/}
{field: http.status, ge: 200, lt: 300}
```

A field yields zero or more values; transforms apply to each value. The condition holds when
**any** resulting value satisfies the operator. `exists` is the exception: it is about
whether there is any value at all.

### 3.1 Operators

| operator | value | holds when a value… |
|---|---|---|
| `equals` | string | equals it (byte-wise) |
| `prefix` | string | starts with it |
| `suffix` | string | ends with it |
| `contains` | string | contains it (substring) |
| `in` | list of strings | equals one of them |
| `regex` | string | matches the regular expression (unanchored; use `^`/`$`) |
| `bytes` | byte pattern | contains the byte sequence |
| `bytes_prefix` | byte pattern | starts with the byte sequence |
| `gt` `ge` `lt` `le` `eq` | number | is a number within every given bound |
| `exists` | `true`/`false` | the field has at least one value (`true`) / none (`false`) |

* String literals are byte strings (UTF-8 of the YAML text). Numbers and booleans written
  without quotes are accepted as their text (`equals: 404`). Empty literals are rejected.
* `regex` uses the `regex` crate's syntax on bytes: linear-time matching, no look-around and
  no back-references. Patterns are size-limited (§9). `(?i)`, `(?s)` and `(?-u:\b)` work as
  documented by that crate. With `(?-u)`, `.` and classes match arbitrary bytes.
* **Byte patterns** are hex pairs with `??` wildcards. White space is ignored:
  `"4d 5a ?? 00"`. An odd digit count or a pattern made only of wildcards is rejected.
* **Numbers**: numeric fields (`http.status`, `http.body_len`, `payload_len`, ports,
  `length`) are numbers. A byte value is parsed as trimmed ASCII decimal (at most 64 bytes).
  Values that do not parse never satisfy a numeric bound.
* `case_insensitive: true` appends a `lowercase` transform and lower-cases the literals
  (`regex` gets `(?i)`). It does not apply to `bytes`, `bytes_prefix`, numeric bounds or
  `exists`.

### 3.2 Fields

| field | values |
|---|---|
| `protocol` | observation protocol |
| `http.method` | request method |
| `http.target` | raw request target, as sent |
| `http.path` | path part of the target (origin-form: `http://host` is stripped from absolute-form targets), then any decoded variants supplied by the caller |
| `http.query` | query part (after `?`), then caller-supplied variants |
| `http.header.<name>` | values of that header (name case-insensitive) |
| `http.header_names` | every header name, original case, in order |
| `http.header_values` | every header value |
| `http.header_order` | one value: header names joined by `,`, original case |
| `http.param.<name>` | query and body parameter values (see below) |
| `http.args` | every query and body parameter value |
| `http.params_incomplete` | why the two fields above may not show all that a server would see; no value when they do (see below) |
| `http.body` | body prefix (the part the caller kept) |
| `http.body_len` | full body length (number), else the prefix length |
| `http.body_sha256` | body hash supplied by the caller |
| `http.status` | response status (number) |
| `http.version` | protocol version string |
| `command` | each command line |
| `banner` | each client banner |
| `credential.username` / `.password` / `.mechanism` / `.domain` | from captured credentials; `password` covers plaintext secrets only |
| `payload` | raw payload bytes (non-HTTP protocols) |
| `payload_len` | payload length (number) |
| `conn.src_ip` `conn.dst_ip` | addresses as text |
| `conn.src_port` `conn.dst_port` | numbers |
| `conn.transport` `conn.sni` `conn.alpn` | strings |
| `conn.tls` | `true` / `false` |
| `fingerprint.<name>` | client fingerprint strings supplied by the caller (`ja4`, `ja3`, `http2`, `hassh`, `header_order_hash`…) |
| `decoy.product` `decoy.version` `decoy.persona` | the decoy that answered |
| `annotation.pack` `annotation.route` `annotation.stage` | route annotations of the decoy |

Parameters come from the query and then from the body, according to `Content-Type`:

* `application/x-www-form-urlencoded`: pairs, form-decoded once (`+` → space), like the query;
* `multipart/form-data`: each named part's content under its name, and its file name
  (`filename`, `filename*`) under `<name>.filename`;
* `application/json` and `+json` types: every string, number, boolean and `null`, named by
  the dotted path of its object keys (`user.name`); array elements share the array's name.

The JSON and multipart readers are more forgiving than a strict parser, so that nothing put
in front of a parameter hides it: any nesting depth, numbers out of range (given as written),
lone surrogates (read as U+FFFD), a byte order mark, any number of part headers. A body that
was cut off gives the parameters read before the cut. At most `max_body_bytes` of a body are
read and `max_params` parameters kept; names that a rule asks for (`http.param.<name>`) are
kept past that, up to as many again. Compressed bodies are not decoded.

Whenever something was not read, or would be refused by a strict parser, the attribution
carries the note `parameters incomplete: <reasons>`, `AttributorStats::params_incomplete`
counts it, and `http.params_incomplete` yields the reasons, so a rule can match on them
(`{field: http.params_incomplete, exists: true}`):

| reason | meaning |
|---|---|
| `limit` | more parameters than `max_params` (or more than 16 file names on one part) |
| `body_limit` | the body is longer than what was read |
| `malformed` | broken or cut off: something was guessed or left out |
| `irregular` | read here, refused by common strict parsers: nesting over 128, a number out of range, a lone surrogate, a control character in a string |
| `value_cut` | a name or value longer than `max_value_len` |

Every value is truncated to `max_value_len` bytes. A field yields at most
`max_values_per_field` values; `http.param.<name>` and `http.args` are bounded by
`max_params` instead (at most twice it).

### 3.3 Transforms

`transforms` is a list applied in order. Each transform takes one value and produces zero or
more values. All transforms are total: they never fail and they keep bytes they cannot
interpret.

| transform | effect |
|---|---|
| `url_decode` | percent-decode once; `%uXXXX` (IIS style) decodes to UTF-8; invalid escapes kept |
| `url_decode_all` | percent-decode until the value stops changing, at most `max_decode_rounds` times |
| `lowercase` | Unicode lower case on valid UTF-8 runs; other bytes kept |
| `normalize_path` | on the part before `?`: `\` → `/`, repeated `/` collapsed, `.` and `..` resolved without climbing above the root |
| `strip_path_params` | removes `;params` from each path segment: `/a/..;x/b` → `/a/../b` |
| `base64_decode` | standard or URL-safe alphabet, padding optional; if the whole value is not base64, every embedded run of at least `min_base64_run` characters is decoded into its own value; nothing to decode → no value |
| `hex_decode` | whole value when it is hex (optional `0x`), otherwise `\xHH` escapes in place; nothing to decode → no value |
| `unicode_nfkc` | NFKC on valid UTF-8 runs (full-width `／` → `/`) |
| `fold_overlong_utf8` | over-long UTF-8 forms to the shortest form (`\xC0\xAE` → `.`) |
| `html_entity_decode` | numeric references and `&amp; &lt; &gt; &quot; &apos;` |
| `compress_whitespace` | runs of ASCII white space → one space, trimmed |
| `remove_whitespace` | removes ASCII white space |
| `trim` | trims ASCII white space |
| `{remove_chars: "^\"'"}` | removes every listed ASCII character |
| `length` | replaces the value by its byte length (a number) |

A typical normalisation chain for paths is
`[url_decode_all, fold_overlong_utf8, unicode_nfkc, lowercase, strip_path_params, normalize_path]`.

## 4. Sequences (multi-step signatures)

```yaml
sequence:
  ordered: true            # default true; false = all steps, any order
  within_ms: 600000        # optional: first to last step within this time
  steps:                   # two to `max_sequence_steps`
    - id: upload           # optional, default step<N>; unique within the sequence
      when: <condition>
    - id: invoke
      when: <condition>
```

* Steps are matched against the observations of one session. With
  `Attributor::attribute_in_session` the caller keeps a `SessionState`. With
  `Attributor::attribute` the observation's `prior` list (oldest first, the last
  `max_prior_observations` used) is replayed.
* **Ordered**: there must be step hits at strictly increasing observation positions, with
  the last step matched by the current observation. **Unordered**: every step needs a
  distinct observation (a bipartite matching), the current observation among them.
* The window is measured between the earliest and latest chosen hit timestamps.
* The sequence fires on the observation that completes it. The evidence lists every step
  with its observation index and timestamp.
* Each step keeps at most `max_hits_per_step` recent hits. A session tracks at most
  `max_session_sequence_rules` sequence rules. When it is full, the rule that progressed
  least recently is dropped to make room.

## 5. Tools

```yaml
tools:
  - id: example-scanner              # required, unique among tools
    name: Example Scanner            # required
    kind: scanner                    # optional, free text
    version: "3.1"                   # optional: version the indicators were captured from
    references: [lab-run-0042]
    min_confidence: 0.5              # optional (attributor default 0.5)
    indicators:
      - id: user-agent
        weight: 0.6                  # (0, 1]
        required: false              # optional; true = tool not reported without it
        protocol: http               # optional
        when: {field: http.header.user-agent, prefix: "ExampleScanner/"}
      - id: tls
        weight: 0.5
        when: {field: fingerprint.ja4, equals: "t13d..."}
      - id: probe-order
        weight: 0.4
        sequence: {within_ms: 60000, steps: [{when: ...}, {when: ...}]}
      - id: cadence
        weight: 0.3
        timing:
          min_observations: 5        # at least 3
          median_interval_ms: [50, 500]
          max_cv: 0.2                # coefficient of variation of the intervals
          # min_cv: 1.0              # for irregular, human-like cadence
```

* Each indicator has exactly one of `when`, `sequence` and `timing`.
* An indicator that matched once in a session stays matched for the rest of the session.
* Tool confidence is `1 − Π(1 − weight)` over the matched indicators. The tool is reported
  when every `required` indicator matched and the confidence reaches `min_confidence`.
* A signature's `yields.tool` also names a tool, at that signature's confidence. Evidence
  for one tool from several sources combines as in §8.

## 6. IDS alert records

The attributor reads alerts that the caller attaches to `Observation::ids_alerts`.
`IdsAlert::from_eve_json` / `parse_eve_lines` parse one JSON record per line. The record
layout is the "EVE" one, checked against records of Suricata 7.0.10 and 8.0.8
(`tests/fixtures/captured-suricata`):

| record field | `IdsAlert` field |
|---|---|
| `event_type` | records other than `"alert"` are skipped |
| `timestamp` (`YYYY-MM-DDTHH:MM:SS[.frac](Z\|±HHMM\|±HH:MM)`) | `ts_ms` |
| `flow_id`, `src_ip`, `src_port`, `dest_ip`, `dest_port`, `proto` (lower-cased) | same names |
| `alert.gid`, `alert.signature_id` (required), `alert.rev` | `gid`, `sid`, `rev` |
| `alert.signature`, `alert.category`, `alert.severity` | `message`, `category`, `severity` |
| `alert.metadata` (object of string lists) | `metadata` |
| `alert.references` (list of strings: `type,value`, or a URL) | `references` |
| `http.url`, `http.http_method` | `http_url`, `http_method` |

Records over 256 KiB are rejected (`IdsError::TooLarge`).

A sensor writes rule metadata and references only when told to. The captured records were
written with:

```yaml
outputs:
  - eve-log:
      types:
        - alert:
            metadata:
              app-layer: true
              flow: true
              rule:
                metadata: true
                reference: true
```

Suricata 7.0.10 writes no references with these settings; 8.0.8 writes each one as a URL built
from its `reference.config` (`https://cve.mitre.org/cgi-bin/cvename.cgi?name=2021-44228`).

**Mapping** (`IdsMapping`, every key configurable):

* vulnerabilities from metadata keys `vuln_metadata_keys` (default `cve`) and from
  references: confidence `structured_confidence` (0.8). Every `year-number` pair of a value
  counts, so `CVE_2099_0001` is normalised and `CVE_2099_0001_CVE_2099_0002` names two (at
  most 16). A reference counts when its type is in `cve_reference_types` (default `cve`;
  `cve,2099-0002` → `CVE-2099-0002`) or it contains one of `cve_reference_urls`
  (`cvename.cgi?name=`, `cvedetails.com/cve/`, `cve.org/cverecord?id=`,
  `nvd.nist.gov/vuln/detail/`);
* otherwise from `CVE-…` text in the rule message, when `extract_from_message` is true:
  `message_confidence` (0.6);
* techniques from metadata keys `technique_metadata_keys` (default `mitre_technique_id`);
* an alert naming no vulnerability still contributes at `unlabelled_confidence` (0.3);
* stage from `stage_by_rule` (`"gid:sid"` or `"sid"`), else from `stage_by_category`;
* `ignore_rules` drops rules entirely.

**Joining** (`IdsAlertIndex`): a bounded ring of recent alerts. An alert matches an
observation when it is on the same flow (both endpoints, either direction, same transport
when both are known) and within `window_ms`. When both carry an HTTP target, the targets
must also be equal.

## 7. Scanner templates (reverse index)

`TemplateIndexBuilder::add_dir` / `add_yaml` read templates in the community YAML format of
nuclei-templates. It is a third-party format, so reading is **lenient**: unknown keys are
ignored, and a template that cannot be used is skipped and listed in the `TemplateLoadReport`
with the reason. The index answers the question "which public check does this request look
like?". How much of the public corpus it covers and how often it is right is in
`README.md`, "Measured".

* **Identifiers**: `id`, `info.name`, `info.reference`, `info.tags`,
  `info.classification.cve-id` / `cwe-id`, `info.metadata.vendor` + `product`. A template
  whose `id` is a CVE identifier also names that CVE.
* **HTTP shapes**: from `http:` (or legacy `requests:`) blocks, each `path` entry with the
  block `method`, and each `raw` request (request line, headers, body; the target may hold
  spaces). From `headless:` blocks, the URL of each `navigate` step, as a `GET`.
  Requests of `self-contained` templates to a fixed third-party host are not indexed: they
  never reach the scanned system.
* **Placeholders**: a leading `{{BaseURL}}` matches any path prefix (never into the query, and never one holding a
  `..` segment, `..;`, a NUL or an empty segment, escaped or not); a
  leading `{{RootURL}}` anchors the path at the root. Constants become literals: `variables`
  (a partly constant one, such as `{{randstr}}.php`, keeps its constant parts), `payloads`
  lists (inline, one item per line, or a file; an empty item is the empty string) and the
  helper calls `base64`, `base64_decode`, `url_encode`, `url_decode`, `hex_encode`,
  `hex_decode`, `md5`, `to_lower`, `to_upper`, `trim_space`, `reverse`, `concat`, `replace`
  and `repeat` over constants, with `+`. A placeholder of literals alone (`{{7*7}}`,
  `{{'a'}}`) is kept as written, braces and all. Everything else is a wildcard. Other
  template syntax (`§…§` markers, flow logic) is not interpreted.
* **What is sent** (as captured from nuclei 3.11.1, `tests/captured_reader.rs`):
  `url_encode` leaves letters, digits and `-_.!~*'()` and writes a space `%20`; a backslash
  in a helper's string is dropped and the next character kept; a raw request line is cut at
  the first white space and a `path:` or raw target at `#` (not for `unsafe` requests); body
  lines end in CR LF, and a `Transfer-Encoding: chunked` of a raw request is not sent (the
  body goes with a `Content-Length`). When the path of a request holds a `%` that starts no
  escape, every `%` of the path is written `%25` (not for `unsafe` requests). Targets are
  compared in one form on both sides: in the query `+`, `%20` and a space are one, empty
  parameters are dropped, `a=` is `a`, parameters of one name are brought together, and a `?`
  with nothing after it is not a query.
* **Payload lists**: a list is expanded into shapes while `max_shapes_per_template` allows;
  beyond that it stays one token that matches any of its items (up to 4096 items or 128 KiB;
  a longer list is a wildcard, never cut). Payload files are read only from under the root
  given with `set_root` (`add_dir` sets it to its directory), by relative path without
  `..`, at most 2 MiB each and 2048 files.
* **Markers**: the headers a template sets itself (not those of `ignored_headers`, nor with a
  placeholder in the name; a cookie header gives one marker per cookie), each with up to
  three literal parts of at least 3 bytes that must occur in the value; and body literals of
  at least `min_body_marker` bytes (at most six).
* **What identifies** (decided by `build` over all templates, since it is what few of them
  send). A word cut by a wildcard is not a word, and field names do not count.
  * A target: a word that at most `max_labels` templates use, or a half-encoded dot segment
    (`.%2e`), or, for a path with no unknown part, at least `long_path_literal` (16) letters
    and digits in path and values (percent-decoded), when at most `max_labels` templates send
    it.
  * A header or body value: such a word of at least `min_identifying_value` (5) letters and
    digits; or an `X-` header with a constant in its value whose name at most `max_labels`
    templates set.
  * A request that carries one of `payload_marks`: all its words together belonging to at
    most `max_labels` templates. Each place has its own marks: in an XML body `<` and `'`
    are not marks, in a JSON body `\` is not, and `\r`, `\n`, `\0` mark only a target or
    a header.
  * A request that sends a credential (a field, placeholder or `multipart` part named in
    `credential_fields`, or `Authorization: Basic`, `Digest`, `NTLM` or `Negotiate`) and no
    exploit: only a password of the template's own, or an `Authorization` value of its own.
  * A `generic_headers` entry is required only when at most `max_labels` templates set that
    value or it holds a payload mark, and identifies only in the second case.
  * A shape with neither an identifying target (of `strong_path_literal` letters and digits
    at least) nor an identifying value is dropped. So are, when they carry no exploit, a
    request of a template that logs in that only fetches a page, and a fetch of a file under
    a random name. A template with no shape left is skipped and listed in the report.
* **Network shapes**: from `network:` / `tcp:` inputs, literal parts of `data` (`type: hex`
  decoded) of at least `min_payload_marker` bytes; markers of one repeated byte are
  dropped. All of a shape's markers must occur in the observation's `payload`.
* **Matching**: the method must be equal (case-insensitive). The shape must match the
  origin-form target in the form above, raw or percent-decoded once. A match is a label when
  an identifying header or body value is there, whatever else is missing, or when the target
  identifies the template and every marker is there (a body that was not all seen may hide
  one, and then the target alone does not speak).
* **Choosing**: many templates fit a generic request. Only matches whose matched literal
  bytes are at least `min_specificity` (0.9) of the most specific match count, and when more
  than `max_labels` (5) templates remain, the request names none of them.
* **Not read**: response matchers (`matchers`, `matchers-condition`, `extractors`) judge the
  answer, not the request. Two templates that send the same request are both named.
* **What names the vulnerability**: the request holds an exploit (a mark in the target, or in
  a header or body marker that matched); or, for a template that sends no exploit, an
  identifying value of a header or the body matched; or the request is all there is to the
  check. A request that is only a step on the way to the check (the login page, the form, the
  guess of a common password) does not name it. A shape that holds a `..` segment and a
  well-known file (`etc/passwd`, `etc/shadow`, `etc/hosts`, `etc/group`, `win.ini`,
  `boot.ini`, `proc/self/environ`, `WEB-INF/web.xml`), no header value of its own and no
  other word that at most `max_labels` templates use, names no vulnerability and no product
  (a half-encoded segment is excepted when the request writes one too). A check is one fetch when its template makes
  one request (the alternatives of one `path:` list count as one), a `GET` or `HEAD` with no
  body and no header of its own (`generic_headers`, `ignored_headers`), marks no exploit,
  sends no credential, has no `headless`, `network`, `tcp`, `javascript`, `code`, `dns`,
  `file`, `ssl`, `websocket` or `flow` part, compares no version (`compare_versions`), and no
  other template given to `build` asks for the same method and target.
* **Result**: a `scanner_template` contribution with stage `check`, the template's
  identifiers and a confidence: `base_confidence` (0.7), plus `marker_bonus` (0.2) when a
  value of the template's own matched, capped at `max_confidence` (0.9); at most
  `url_confidence` (0.5) when only the URL matched, it marks no exploit and it is not the
  whole of a one-fetch check. When the request
  does not name the vulnerability, the contribution carries no vulnerability and no product,
  its evidence says so, and its confidence is at most `probe_confidence` (0.3). The template
  `id` may itself look like a CVE number; `vulns` is what is claimed.

## 8. Combination

Each source produces `Contribution`s: `pack_signature`, `signature`, `ids`,
`scanner_template`, `pack_route` and `tool_library`. Contributions are grouped into
**findings**, one per vulnerability identifier, or one per `source:id` when a contribution
names no vulnerability.

**Precedence**, highest first: `pack_signature` > `signature` > `ids` > `scanner_template` >
`pack_route`.

**Confidence of a finding**:

1. any `pack_signature` contribution → `1.0`, `certain: true`;
2. otherwise take the highest confidence within each source kind (several rules of one kind
   are not independent evidence), then combine the kinds as independent evidence:
   `1 − Π(1 − c_kind)`, capped at `max_uncertain_confidence` (0.99).

Example: template 0.7, IDS 0.8 and signature 0.8 give `1 − 0.3·0.2·0.2 = 0.988`.

**Stage and product** come from the highest-precedence contribution that names one; among
equals the furthest stage wins. **Techniques, tools and references** are unions, highest
precedence first. `product_matches_decoy` compares the product with `decoy.product`
(trimmed, case-insensitive equality). It is absent when either one is unknown.

**Pack route**: when an observation carries a route annotation for a pack and none of that
pack's signatures matched, a `pack_route` contribution (`pack_route_confidence`, 0.3) names
the pack's vulnerabilities (taken from its signatures) and the annotation's stage.

**Top level** of an `Attribution`: findings are sorted by certainty, then confidence, then
best source precedence, then stage, then whether they name a vulnerability.
`vulns` and `techniques` collect findings at or above `min_report_confidence` (0.2).
`stage`, `product` and `confidence` come from the first finding (`primary`). Every
contribution is kept in `contributions`, and each finding lists the indexes of its own.

**Stage tracking** (`attribute_in_session`): every finding whose confidence is at least
`stage_min_confidence` (0.4) may advance the session's furthest stage. Each advance records
a `StageTransition` (from, to, observation index, timestamp, finding, confidence, evidence
labels). Stages: `check < trigger < payload_delivery < execution < interactive`. A per-vuln
furthest stage is also kept.

## 9. Limits

All limits are in `Limits` (serde, every field optional). The defaults are:

| limit | default | applies to |
|---|---|---|
| `max_rule_file_bytes` | 8 MiB | one rule file |
| `max_rules` | 200 000 | signatures + tool indicators in a library |
| `max_condition_depth` / `max_condition_nodes` | 24 / 512 | one condition |
| `max_literal_len` / `max_regex_len` | 4096 / 4096 | one operator value |
| `regex_size_limit` / `regex_dfa_size_limit` | 1 MiB / 1 MiB | compiled regex |
| `max_sequence_steps` | 16 | one sequence |
| `max_value_len` / `max_values_per_field` | 64 KiB / 64 | field values and transform outputs; the bytes of a request target matched against templates |
| `max_decode_rounds` / `max_transform_outputs` / `min_base64_run` | 8 / 16 / 16 | transforms |
| `max_params` | 256 | parsed parameters per request |
| `max_body_bytes` | 1 MiB | body bytes read for parameters and template markers; payload bytes read for network shapes |
| `max_prior_observations` | 64 | `Observation::prior` replayed |
| `max_ids_alerts_per_observation` | 64 | IDS alerts read per observation |
| `max_session_sequence_rules` / `max_hits_per_step` | 1024 / 8 | session sequence state |
| `max_session_timestamps` / `max_session_tool_hits` | 64 / 512 | session timing and tool state |
| `max_stage_transitions` / `max_tracked_vulns` | 64 / 256 | stage tracking |
| `max_template_file_bytes` / `max_template_files` / `max_template_dir_depth` / `max_shapes_per_template` | 1 MiB / 50 000 / 16 / 64 | template index |

YAML parsing also bounds nesting depth and alias expansion (`serde_yaml_ng`). An observation
with oversized fields is truncated, not rejected.
