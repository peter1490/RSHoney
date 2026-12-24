# Stage `alert` (rsh-alert)

Runs rsh-alert's rule engine over what the pipeline knows
about each item and publishes the resulting alerts. Without `rules_file` the stage loads no rule
and changes nothing (one `warn` log at registration).

## Consumes and emits

| | |
|---|---|
| Needs | `event` |
| Runs after | `cluster`, `visits`, `sessionise` (so after `enrich`, `credentials`, `attribute`, `novelty`) |
| Partition | `Single` (one lane; see below) |
| Sees carriers | yes (session records closed on ticks, records of other sessions) |
| Emits | `DerivedRecord::Alert`, published, on the item (or on a carrier for tick actions) |

Record keys (deterministic; sinks deduplicate by key):

| Engine action | Key |
|---|---|
| alert opened | `alert:<alr_id>:opened` |
| re-notified | `alert:<alr_id>:renotified:<notifications>` |
| updated (off by default) | `alert:<alr_id>:updated:<count>` |
| closed | `alert:<alr_id>:closed` |
| rate-cap notice | `alert:rate-cap:<rule>:<window start ms>` |

`<alr_id>` is the engine's, with one exception: an alert raised by a session record and
deduplicated on that session takes its id from a digest of its dedup key. A session closed a
second time after a crash is then the same alert, not a new one. Such an alert has no
`previous_alert` line.

`AlertRecord` carries `alert_id`, `action`, `status`, `count`, `first_seen`, `last_seen`,
`sources` and `summary` as fields. Once the pipeline has taken up replayed messages, its
records are written with `Derived::revision` (when this run's lane stage was built, Unix ms):
the store sink then lets this run's title, summary, severity and reasons replace those of a
record that says as much. The reason lines repeat the identifier and action:
`alert_id: alr_…`, `action: opened|renotified|updated|closed`, then `rule`, `count`, `seen`, `summary`,
entity lists (`sources`, `decoys`, `vulnerabilities`, `tokens`, `users`, `artifacts`, `sensors`),
`previous_alert`, `evidence` (event ids or digests). `sessions` and `actors` carry the alert's
entities; `dedup_key` is rsh-alert's (`<rule>/<hash>`).

`sessions` holds at most `text.max_listed` of them. `sessions_total` says how many the alert has,
at least, and `sessions_cut` that the list does not hold every one (also when the engine's own
bounded sets overflowed). The alert rows keep both, so that the API can say the list is cut and
look the others up (rsh-store `Jobs::alert_sessions`, by the grouping the `dedup_key` stands
for; `stage_alert` checks that both compute the same digest).

## What we run (`estate_exposure`)

docs/05 and docs/06 §4.4 rate an exploit attempt by whether the organisation runs the product.
rsh-api keeps one document per vulnerability in rsh-store's keyed documents: namespace
`estate_exposure`, key the upper-case identifier, value `{"product_run": bool,
"exposed_assets": n, "internet_facing_assets": n}`. A flaw the inventory cannot answer for has
no document. For every document of an item that names flaws (`rshoney.attribution.vuln`, a
string or a list; at most 16 per document, 64 per item) the stage reads them and writes,
replacing anything a producer sent:

| Field | Meaning |
|---|---|
| `rshoney.estate.correlation` | `run`, `not_run` or `unknown` |
| `rshoney.estate.product_run` | only when known: `true` if any named flaw's product is run, `false` only if every one has a document saying no |
| `rshoney.estate.exposed_assets`, `internet_facing_assets` | only with `product_run`: the largest count among the flaws that are run (0 when none is) |

So a rule tells "not run" (`product_run: false`) from "unknown" (`product_run` absent,
`correlation: unknown`). Without the store, with `exposure.enabled: false`, or when a read fails
or takes over `timeout_ms` (counted `exposure_lookup_failed`; the store is then left alone for
5 s), a flaw is unknown. A document that does not parse counts `exposure_record_invalid` and is
unknown. Answers are cached per lane for `cache_ttl_secs`, so a changed import reaches alerts
that late. rsh-alert's shipped pack uses these fields (`high.exploit-exposed-assets`,
`med.known-exploit-product-run`, `med.known-exploit-exposure-unknown`,
`low.known-exploit-product-not-run`); the illustrative pack here does not. The lookup runs before the
engine, so what the alert's severity was decided on is in the documents it evaluated; a replay
after a changed import can rate the same event differently. The store is the binary's
(`EstateExposureStore`, `app.rs`); tests give their own through `Services`.

## Partition: `Single`

The default model needs a global view: first-seen values (`high.new-tool` style), sequences keyed
by actor across addresses, deduplication across decoys and the global rate cap. One engine
instance sees every item in the pipeline's global order (the merger restores it before a
single-lane segment), so a restart, or a replay that brings the items in the same order,
rebuilds the same state and the same identifiers.

**Clock.** The engine runs on a lane clock, not on the wall clock: the largest activity time seen
(event time, or ingest time when the event's clock was flagged), advanced on ticks to at least
the tick floor less `tick_lag_secs`: the bus time the lane is known to have reached (see the
crate README), never the wall clock while older messages still wait. Engine alert identifiers come from the item's deterministic environment
(`StageContext::item_env`; tick actions from an environment seeded by the tick number), so the
same input gives the same `alr_…` ids and keys after a kill and a restart
(`tests/it/stage_alert.rs`, `kill_and_restart_give_the_same_alert_ids_and_keys`).

## Configuration: `stages.alert`

Unknown keys are rejected everywhere. Files are read once, at registration; `--check` reports
every error below (registration is side-effect free, so `check_only` changes nothing).

| Key | Default | Meaning |
|---|---|---|
| `rules_file` | none | rsh-alert rule pack (YAML, `crates/rsh-alert/RULES.md`). Absent: no rule, pass-through. |
| `engine_file` | none | rsh-alert `EngineConfig` (YAML): lateness, auto-close, re-notification, suppression lists, mutes, maintenance, destinations, limits. Absent: rsh-alert's defaults. Requires `rules_file`. |
| `emit.opened` / `renotified` / `updated` / `closed` | true / true / false / true | Engine actions that become records. One addressed to a console route becomes a record too, for that destination alone. |
| `rate_caps.window_secs` | 60 | Tumbling window, lane time, aligned on multiples. 1..=86400. |
| `rate_caps.per_rule` | 30 | Records per rule per window. 1..=1 000 000. |
| `rate_caps.global` | 200 | Records per window, all rules. 1..=1 000 000. |
| `rate_caps.per_rule_overrides` | {} | Rule id → cap. Must name rules of the pack. |
| `rate_caps.max_deferred` | 1000 | Records waiting for room. Beyond, the lowest priority is dropped and counted. |
| `rate_caps.notice_rule` | `pipeline.alert-rate-cap` | Rule name of the notice record. |
| `rate_caps.notice_severity` | none | Severity of the notice (none: the capped alert's). |
| `inputs.derived_events` | true | Evaluate events the pipeline made for the item (enrich's honeytoken events). |
| `inputs.session_phases` | `[closed]` | Session-record phases evaluated (`opened`, `updated`, `closed`). |
| `inputs.findings` | true | Evaluate other stages' findings. |
| `inputs.links` | true | Evaluate other stages' links. |
| `inputs.max_documents_per_item` | 64 | Documents per item (the rest are counted and skipped). 1..=4096. |
| `text.max_title_chars` / `max_reason_chars` / `max_reasons` / `max_listed` | 256 / 512 / 16 / 32 | Record text bounds. |
| `tick_lag_secs` | 60 | On a tick the lane clock advances to at least the tick floor less this. |
| `exposure.enabled` / `cache_ttl_secs` / `max_cached` / `timeout_ms` | true / 30 / 4096 / 250 | The organisation's exposure (below). |

Registration errors: unreadable files, rule packs or engine configurations rsh-alert rejects
(parse and semantic checks: windows, mutes, suppression lists, destinations), out-of-range caps
and limits, overrides naming unknown rules, `engine_file` without `rules_file`, unknown keys.

## Mapping: pipeline data → rule fields

Four document shapes are evaluated, one engine call each, in this order per item:

1. **The event** (`rsh_core::Event` as JSON, as stored, with the item's annotations):
   * `rshoney.source` (rebuilt from the enrich annotation; producer values are replaced):
     `own_tooling`, `research_scanner` (address-list classes), `known_scanner` (true only when
     the address is on a scanner list, reverse-DNS rule, or the research-scanner class),
     `known_scanner_name`, `scanner_claim` (a user-agent rule match: a claim, never sets
     `known_scanner`), `class` (source class from local evidence), `collapsed`.
   * `rshoney.pipeline` (rebuilt): `key`, `flags` (codes), `skipped`, `fingerprints`
     `[{kind, value}]`, `token_trip_count`, `token_trips` `[{kind, class, role, method, field,
     key_standing, honeytoken_id, planted_decoy, planted_session, campaign}]`,
     `finding_count`, `findings` `[{stage, kind, severity}]`, `session {id, position, late,
     out_of_order, opened}`, `visit_id`. Lists hold at most 32 entries.
   * `rshoney.credential` (credential attempts): the secret is removed; `directory_match`
     (directory class other than `no_match`, or a `directory_match` finding),
     `directory_class`, `honey_used`, `confirmed_valid` (a `valid_credential` finding of the
     credentials stage), `record_id` are rebuilt from the credentials annotation (producer
     values removed).
   * `rshoney.attribution.*`, `rshoney.novelty`, `rshoney.actor.id` as the attribute and novelty
     stages left them on the event.
2. **Events made by the pipeline** for the item (`DerivedRecord::Event`, e.g. `rshoney.honeytoken`
   tripped events from enrich), with the same `rshoney.source` and `rshoney.pipeline` blocks.
3. **Session records** (`event.dataset: pipeline.session`, `event.action: <phase>`):
   `@timestamp` = last seen, `source.{ip, port, as, geo, domain}`, `session` = the full
   `SessionSummary` (`session.counts.credentials`, `session.protocols`, …),
   `rshoney.session.id`, `rshoney.decoy`, `rshoney.actor.id`,
   `rshoney.attribution.{source_class, stage, vuln, technique, tool}`.
4. **Findings** (`pipeline.finding`): `source.ip`, `finding.{stage, kind, severity, summary,
   event_key}`, `rshoney.session.id`, `rshoney.decoy.id`; and **links** (`pipeline.link`):
   `link.{type, from, to, strength, evidence_count}` (time: lane clock).

In every document, C0 control characters (except tab, CR, LF) and DEL are replaced by U+FFFD:
no value can contain the separator rsh-alert puts between key parts.

**Fields nobody produces yet** (rules on them never fire): `rshoney.source.declared_scanner`,
`rshoney.triage.{id, status}`, `rshoney.containment.*`, `rshoney.artifact.family` (the malware
stage runs after this one), `rshoney.sensor.group`.

## Deduplication keys and crafted input

rsh-alert hashes the values of a rule's `dedup.by` (and threshold/sequence `by`) fields. An
attacker who controls such a value can aim at someone else's key: a missing value is rendered
`(none)`, arrays are joined with `,`, long values are cut to a prefix plus a hash, and parts were
joined with an unescaped separator (neutralised here by the control-character replacement).
**Rules must deduplicate on pipeline- or farm-controlled fields only**: `rshoney.decoy.id`,
`source.ip`, `rshoney.session.id`, `rshoney.actor.id`, `rshoney.honeytoken.id`,
`link.from`/`link.to`, `finding.kind`, `observed_system`. The illustrative pack
(`tests/fixtures/stage-alert/illustrative-rules.yaml`) uses only these:

| Rule | Dedup / group fields |
|---|---|
| `crit.internal-decoy` | `rshoney.decoy.id`, `source.ip` |
| `crit.honeytoken-production` | `rshoney.honeytoken.id`, `rshoney.honeytoken.observed_system` |
| `high.honeytoken-trip`, `crit.credential-valid`, `med.directory-match`, `low.credential-attempt` | `source.ip`, `rshoney.decoy.id` |
| `low.bruteforce` (threshold) | `source.ip`, `rshoney.decoy.id` |
| `high.execution-then-manual` (sequence) | `rshoney.actor.id` or else `source.ip` |
| `med.high-novelty`, `med.session-credentials` | `rshoney.session.id` |
| `med.credential-finding` | `finding.kind`, `source.ip` |
| `high.cluster-link` | `link.from`, `link.to` |
| `info.research-scanner` | `source.ip` |

Producer-supplied `rshoney.source`, `rshoney.pipeline` and `rshoney.credential.{directory_match,
confirmed_valid, …}` are replaced, so a sender cannot mark itself as own tooling or a known
scanner (suppressed by rsh-alert's default lists). Titles are rendered once by rsh-alert (values
capped at 200 bytes, never re-expanded); the stage then replaces control and bidirectional
characters with spaces and bounds every text (`text.*`). Tests:
`crafted_keys_cannot_suppress_someone_elses_alert`, `crafted_values_are_bounded_and_never_interpreted`,
`claimed_or_supplied_conclusions_are_not_honoured`, `hostile_values_never_panic` (proptest).

## State, caps, rate limits

* **Engine state** (rule windows, open alerts, closed index, suppression reports): bounded by
  rsh-alert's `limits` (`max_groups_per_rule`, `max_entries_per_group`, `max_open_alerts`,
  `max_closed_index`, …), expired by event time and on ticks (`Engine::tick`).
* **Rate caps**: every record (opened, re-notified, updated, closed) of an unmuted alert passes the per-rule and the
  global cap of the current window. A record over a cap is **deferred**, not dropped: the queue
  is released most severe first, then oldest, as windows roll (on the next item or tick). A
  notice record (`rate_caps.notice_rule`) is published the first time a rule is capped in a
  window. Beyond `max_deferred` the lowest-priority records are dropped (`rate_cap_dropped`).
  The record of a muted alert notifies nobody: it takes no room, waits only behind an earlier
  record of its own alert, and is the first dropped from a full queue.
  So a flood of low alerts cannot hold back a critical one
  (`a_flood_of_lower_alerts_cannot_hold_back_a_critical_one`).
* **Snapshot** (lane 0, JSON, format 1): lane clock, tick counter, `rsh_alert::EngineSnapshot`,
  cap windows and queue, and the console's last accepted set (no secret). Restore checks the
  format, runs that set again before the engine's state (crate README, "Restarts"), and drops
  rules removed since the snapshot with a warning. Size stays flat once the limits are reached
  (`state_stays_bounded_under_a_flood_of_distinct_keys`); the console's set is bounded by
  `store.console.max_records` per collection.

Metrics (`rsh_workers_stage_counter_total{stage="alert",name=…}` and the stage gauge family): `documents`, `documents_skipped`,
`alerts_opened`, `firings_suppressed`, `records_emitted`, `rate_capped_rule`,
`rate_capped_global`, `rate_cap_released`, `rate_cap_dropped`, `digests_held_back`; gauges `open_alerts`,
`rate_cap_queue`. Labels never carry input values.

## Late, out-of-order events and closed sessions

* Every document advances the lane clock to its event time (never backwards). An event older
  than rsh-alert's `allowed_lateness` behind the lane clock is dropped from windows by the engine
  (counted in its stats); within the lateness it is evaluated at its own time. Events with a
  future timestamp beyond `max_future_skew` are evaluated at the lane clock.
* Sessions closed for inactivity or after their connections closed arrive as session records on
  carriers when sessionise's tick closes them; with `session_phases: [closed]` they are evaluated
  once per closed version (`pipeline.session`, `@timestamp` = last seen). A late event of a closed
  session produces an `updated` record (not evaluated by default) and is evaluated as an event.
* Windows (thresholds, sequences) are keyed by the rule's `by` fields, not by session, so they
  span session closes (`windows_span_events_and_a_session_close`).

## Verified and assumed

Verified by tests (`tests/it/stage_alert.rs`, run with `cargo test --test it stage_alert::`, 17 tests): publication and severities, deduplication,
every document shape, suppression lists, producer claims ignored, windows across events and a
session close, rate caps and priority release, crafted keys and values, no secret in alerts,
logs, metrics or snapshots, bounded state, snapshot and restore across a restart, identical ids
and keys after kills, pass-through without rules, registration errors, digests (released once,
also across a restart) and the warm reload of engine state from the store. `persist/tests.rs`
covers writing that state back: retries, refused writes, size limits. These run against
rsh-store's in-memory store.

Assumed, not verified against a real system: the illustrative rule pack and engine settings
(written from docs/05 §6, not calibrated on traffic); the meaning of directory classes other
than `no_match`; the tick lag (60 s) as a sensible bound on how far event time may lag.

## Gaps

* Malware findings and `rshoney.artifact.family` do not reach this stage (malware runs after
  `alert`); ordering malware before alert would make them usable.
* rsh-alert's key rendering (`(none)`, `,` joins, long-value cut) is ambiguous by design; only
  rule hygiene protects against it. Escaping in rsh-alert would remove the hazard.
* Mutes and maintenance windows are configuration only (file reload at restart); no API.
* Digests: rsh-alert's held notifications are released as `alert` records with action
  `digest` (no `alert_id`, documents only: not written to the alerts table) when
  `flush_digests()` runs, every `digests.flush_every_secs` (3600) of lane time; the period
  is an assumption, not tuned.
* Engine state (first-seen, throttles, digests) goes to rsh-store (`state`, namespace
  `rsh-workers/alert-state/<name>/…`) after each committed checkpoint and is reloaded in the
  background at start. Items processed before the reload arrives (after `warm_wait_ms`)
  see an empty memory; the late state is merged. `ClearNamespace` deletes at most 64 000
  keys. A write the store refuses (a namespace at its entry limit) is counted
  (`state_writes_rejected`) and stays in the checkpoints only.
