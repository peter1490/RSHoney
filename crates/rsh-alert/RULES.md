# rsh-alert rule language

Rules decide which events deserve attention, how severe they are, and which events
belong to the same alert. They are written in YAML, versioned one by one, and loaded by a
strict loader: an unknown key, a wrong type or an impossible value rejects the pack with a
message that names the exact location. Nothing is guessed.

The default pack (`rules/default.yaml`) implements the severity model of docs/05 §6.
`rules/examples.yaml` shows every rule kind; all of its rules are disabled.

## 1. Pack file

```yaml
format: 1                 # required; the only format this build reads
pack: rshoney-default     # required; 1 to 128 characters
version: 3                # required; pack version (unsigned integer)
description: "…"          # optional
rules:                    # required; at most 10 000 rules
  - id: crit.internal-decoy-interaction
    version: 1
    severity: critical
    title: "Internal decoy {{rshoney.decoy.id}} touched by {{source.ip}}"
    when: { field: rshoney.decoy.exposure, eq: internal }
```

The file is at most 4 MiB. Rule ids are unique within a pack.

## 2. Rule keys

| Key | Required | Meaning |
|---|---|---|
| `id` | yes | 1–128 characters of `a-z 0-9 . _ -`, starting with a letter or digit. Stable across versions. |
| `version` | yes | Integer ≥ 1. Bump it when the logic changes: the engine keeps window/sequence state across a rule reload only when id, version and kind are unchanged. |
| `enabled` | no | Default `true`. Can be changed at runtime (`Engine::set_rule_enabled`). |
| `severity` | yes | `informational`, `low`, `medium`, `high`, `critical`. |
| `title` | yes | Template (§7), rendered when the alert opens. |
| `summary` | no | Template, re-rendered on every update. |
| `description`, `references`, `tags` | no | Free text; lists of at most 64 strings. `tags` are copied to alerts. |
| `when` | yes, except sequences | Condition (§3) selecting the events the rule looks at. `when: true` matches everything. For a sequence it is an optional pre-filter applied before the steps. |
| `threshold` / `sequence` / `absence` / `first_seen` | at most one | Rule kind (§4). None of them: the rule fires on every event matching `when`. |
| `dedup` | no | `{by: [key, …]}`: which firings belong to the same alert (§5). |
| `exclusive` | no | Group name, or `{group: <name>, by: [key, …]}`. When one event fires several rules of the same group, only the most severe one survives; the others are counted as *superseded*. Across events (engine option `exclusive_across_events`, default on), an open alert of the group for the same *activity* (the `by` keys, default the rule's dedup values) closes as `superseded` when a more severe rule of the group fires, and a less severe firing is superseded while a more severe alert is open for that activity. |
| `auto_close` | no | Duration or `never`. Close the alert after this long without a new firing. Default from the engine configuration (24 h). |
| `renotify` | no | List of durations or `never`. Escalating re-notification intervals (§5). Default from the engine configuration (`[15m, 1h, 4h, 1d]`). |

Durations are written `500ms`, `30s`, `10m`, `1h30m`, `2d`, `1w` (at most 3660 days).

## 3. Conditions

A condition is a field test or a boolean combination of conditions.

```yaml
when:
  all:
    - { field: rshoney.decoy.exposure, eq: internal }
    - { field: source.ip, cidr: [10.0.0.0/8, "fd00::/8"] }
    - not:
        any:
          - { field: user.name, in: [backup, svc-monitor], ci: true }
          - { field: rshoney.source.own_tooling, eq: true }
```

* `all: [ … ]` — every child matches (at least one child).
* `any: [ … ]` — at least one child matches (at least one child).
* `not: { … }` — the child does not match.
* `true` / `false` — constants.
* `{ field: <path>, <operator>: <operand>, ci: <bool> }` — a field test with exactly one
  operator.

### Field paths

`source.ip`, `rshoney.attribution.vuln`, `@timestamp`. At each level the longest literal key
wins, so both nested objects (`{"source": {"ip": …}}`) and dotted keys
(`{"source.ip": …}`) resolve. Arrays are traversed: a path through an array yields every
element's value, and a leaf array yields its elements. `null` counts as absent. At most 16
segments of at most 128 bytes; no whitespace, control characters, `|`, `{` or `}`.

### Operators

A path can yield several values (arrays). Unless stated otherwise a test matches when **any**
value passes it.

| Operator | Operand | Matches when |
|---|---|---|
| `eq` | string, number or boolean | a value equals the operand |
| `ne` | scalar | **no** value equals the operand (true when the field is absent) |
| `in` | list of scalars | a value equals one of them |
| `not_in` | list of scalars | **no** value equals any of them (true when absent) |
| `cidr` | network or list (`10.0.0.0/8`, `2001:db8::/32`, bare address = host) | a value is an IP address inside one of the networks; IPv4-mapped IPv6 addresses match IPv4 networks |
| `prefix` / `suffix` / `contains` | string or list of strings | a string value starts with / ends with / contains one of them |
| `regex` | one pattern | a string value matches (unanchored search; use `^…$` to anchor) |
| `gt` / `gte` / `lt` / `lte` | number | a numeric value compares accordingly |
| `before` / `after` | RFC 3339 instant | an RFC 3339 string value is strictly before / after it |
| `older_than` / `newer_than` | duration | an RFC 3339 value is at least / less than this long before the event's own time |
| `exists` | `true` / `false` | the path yields at least one non-null value (or none) |

Typing is strict: the string `"5"` does not equal the number `5`, `gt` ignores strings,
`eq: true` does not match `"true"`, and `null` never compares. String operators only look at
strings.

`ci: true` makes `eq`, `ne`, `in`, `not_in`, `prefix`, `suffix`, `contains` and `regex`
case-insensitive (operands are lower-cased at load time). On any other operator `ci` is
rejected.

Regular expressions use the `regex` crate: no back-references or look-around, and matching
time is linear in the input, so a pattern such as `(a+)+$` cannot be made slow by an
attacker. Patterns are at most 4096 characters and compile to at most 1 MiB.

Limits per condition: depth 32, 1024 field tests, 10 000 operands per list. During
evaluation at most `max_values_per_field` (256) values per path and `max_field_bytes`
(64 KiB) of any string are examined; a longer string never `eq`-matches.

## 4. Rule kinds

All stateful kinds run on **event time** (`@timestamp`, configurable). An event without a
parsable timestamp uses the engine clock; one more than `max_future_skew` (5 m) in the future
is clamped to the engine clock. Both are counted.

An event is **late** when it falls before `now − (window + allowed_lateness)` (lateness
default 5 m, `now` = engine clock). Late events are counted per rule and not added to
windows or sequences; plain match rules still see them.

`by` lists group keys. Each key is a field path, or alternatives separated by `||` taking the
first one present (`"rshoney.actor.id || source.ip"`). A missing key renders as `(none)`;
long key values are truncated and suffixed with a hash so distinct values stay distinct. At
most 8 keys.

### Match (no kind key)

Fires on every event matching `when`.

### Threshold

```yaml
when: { field: event.dataset, eq: rshoney.credential }
threshold:
  window: 10m
  type: sliding          # sliding (default) or tumbling
  by: [source.ip, rshoney.decoy.id]
  distinct: user.name    # optional: count distinct values instead of events
  gte: 10                # or gt: 9 — one of them, 1 to 100 000
  fire: every_event      # or once_per_window (default every_event)
```

* **Sliding**: windows are half-open, `(x − window, x]`. When an event arrives, every window
  that contains it is evaluated, so an out-of-order event can complete a window that ends
  after older events. The rule fires when one of those windows reaches the threshold.
* **Tumbling**: consecutive windows aligned on multiples of `window` since the Unix epoch
  (`1h` windows start on the hour, UTC). Fires when the event's bucket reaches the threshold.
* `distinct` counts distinct values of the path's first value (events without it count
  towards neither the distinct set nor, for `distinct` rules, the threshold).
* `fire: every_event` (default): every further event while the threshold holds fires again;
  deduplication folds these into the same alert (`Updated`, count grows, evidence rolls).
* `fire: once_per_window`: a tumbling bucket fires once, when it first reaches the
  threshold. A sliding group that fired on the window `(x − window, x]` fires again only for
  a window ending at `x + window` or later, i.e. one made only of later events.
* Bounded: `max_groups_per_rule` groups (least recently used evicted), at most
  `max(max_entries_per_group, threshold)` entries per group (oldest evicted). Evictions are
  counted per rule.

### Sequence

```yaml
sequence:
  ordered: true           # default true; false = all steps in any order
  within: 1d              # first to last step
  by: ["rshoney.actor.id || source.ip"]
  steps:                  # 2 to 16, names unique
    - { name: execution, when: { field: rshoney.attribution.stage, eq: execution } }
    - { name: manual,    when: { field: rshoney.attribution.stage, eq: interactive } }
```

* Fires when, within one group, there is one event per step, in step order when `ordered`
  (by event time, ties by arrival), with first and last at most `within` apart.
* Out-of-order arrival is handled: a step-1 event that arrives after its step-2 event still
  completes the chain if the timestamps are in order.
* One event can match several steps' conditions but fills only one step per chain.
* After a chain completes, the group starts over (events of the chain are consumed).
* Bounded: `max_groups_per_rule` groups, `max_events_per_step` buffered events per step
  (16; oldest dropped). Buffers older than `within + allowed_lateness` expire on `tick`.

### Absence

```yaml
when: { field: event.dataset, eq: rshoney.heartbeat }
absence:
  after: 6h
  by: [rshoney.decoy.id]           # at least one key
  expected: [[dcy_web1], [dcy_vpn]] # optional: groups watched before their first event
```

* Runs on the **engine clock**, driven by `Engine::tick`. A group is watched from its first
  matching event (or from engine start for `expected` groups). When nothing has matched for
  `after`, the rule fires, then again every `after` while the silence lasts.
* The firing has no event; its synthetic document carries the `by` keys, so templates and
  entities can use them, and `$idle` gives the silence so far.
* Bounded: `max_absence_groups`; a full table refuses new groups (counted as
  `groups_refused`) rather than forgetting watched ones.

### First seen

```yaml
when: { field: event.dataset, eq: rshoney.artifact }
first_seen:
  value: rshoney.artifact.family
  by: []          # optional: "first seen per group"
  mode: new       # new (default) or change
```

* `new`: fires when a value (each value, if the path yields several) has never been seen for
  this rule and group. `$values` lists the new values.
* `change`: remembers the last value set per group and fires when it changes (not on the
  first observation). `$values` reads `old → new`.
* Memory lives in the `StateStore` given to the engine (namespace `first_seen/<rule id>`).
  The in-memory store is bounded (LRU, 1 000 000 entries by default); an evicted value can be
  reported again.

## 5. Alerts: deduplication, re-notification, closing

Every firing has a **dedup key**: the rule id plus a hash of the rendered `dedup.by` keys.
Without `dedup`, the key is the kind's `by` keys (threshold, sequence, absence, first seen) or
`[source.ip, rshoney.decoy.id]` for match rules. `first_seen` in `new` mode without explicit
`dedup` adds the new value(s), so each new value is its own alert.

* No open alert with that key: an alert **opens** (`AlertAction::Opened`).
* An open alert with that key: it is **updated** (count, event count, first/last seen,
  entities and evidence merged, summary re-rendered). The alert re-notifies when the next
  `renotify` interval since the last notification has passed: intervals are used in order and
  the last one repeats (`[15m, 1h, 4h, 1d]`: 15 m after opening, then 1 h after that, then
  4 h, then every day). `tick` also re-notifies an alert that received firings since its last
  notification once the interval is due. `renotify: never` (or `[]`) never re-notifies.
* An alert with no new firing for `auto_close` **closes** on `tick` (reason `quiet`). A later
  firing opens a new alert that links to the previous one (`previous_alert`).

Suppression and the `exclusive` rule are applied before this step: a suppressed or
superseded firing neither opens nor updates an alert.

## 6. Severity floors and routing

Rules set the severity; destinations filter it. Destinations are configured in the engine
configuration (see README), not in rule files.

## 7. Templates

`title` and `summary` are text with `{{placeholder}}` substitutions:

* `{{source.ip}}` — a field of the triggering event (first 10 values joined by `, `).
* `{{$rule}}`, `{{$rule_version}}`, `{{$severity}}`.
* `{{$count}}` — threshold/sequence: events in the window or chain; otherwise firings
  folded into the alert.
* `{{$distinct}}`, `{{$values}}` — distinct count and values (threshold with `distinct`;
  first-seen values).
* `{{$group}}` — rendered `by` keys. `{{$window}}` — window, `within` or `after`.
  `{{$idle}}` — absence: silence so far.
* `{{$entities.<kind>}}` — entities accumulated in the alert: `decoy`, `session`, `actor`,
  `source`, `vulnerability`, `token`, `user`, `artifact`, `sensor`.

An unknown variable or an unclosed `{{` rejects the rule. A missing value renders as `?`.
Event values are attacker-controlled: control and bidirectional-override characters become
spaces, each value is capped at 200 bytes, titles at 256 bytes and summaries at 2048 bytes
(configurable). Templates are at most 4096 characters.

## 8. Errors

```text
2 problem(s): rules[3].threshold (rule low.bruteforce-generic): threshold must be between 1 and 100000; rules[7].when.any[1].cidr[0] (rule ex.scan): "10.0.0.0/33": prefix length must be 0..=32
```

`LoadError::Syntax` carries line and column for YAML syntax errors, `LoadError::TooLarge`
the size, and `LoadError::Invalid` up to 100 issues, each with a location (`$`-relative
path), the rule id when known, and a message.
