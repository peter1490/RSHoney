# rsh-alert

Alert engine for RSHoney: decides which events deserve attention, how severe they are, which
events belong to the same alert, what is hidden on purpose (and counted), and where each
alert goes. Implements docs/05 §2.12, §3 and the severity model of §6, docs/06 §3 ("Raise
alerts") and the alert-fatigue controls of docs/07 §8.

It is a standalone library. Events are `serde_json::Value` documents in the platform's shape
(ECS fields plus an `rshoney` block, docs/06 §2). It depends on no other workspace crate
except `rsh-base` (for `Env`: time and randomness). It never performs I/O: callers deliver
the returned `RoutedAlert`s to the SIEM, chat and paging connectors.

* Rule language reference: [`RULES.md`](RULES.md).
* Default pack (docs/05 §6, one rule per bullet): [`rules/default.yaml`](rules/default.yaml).
* Examples of every rule kind (all disabled): [`rules/examples.yaml`](rules/examples.yaml).

## Public API sketch

```rust
use rsh_alert::*;
use rsh_alert::console::{Matcher, destination_of, maintenance_of, mutes_of}; // see below

// Rules: strict YAML loader with precise errors.
let pack: RulePack = RulePack::default_pack()?;          // or RulePack::from_yaml(&text)?
let ids: Vec<&str> = pack.matching(&event, &EvalCtx::default()); // rules whose `when` matches (rule editor)

// Engine: rules + first-seen store + clock/randomness.
let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::SystemEnv::new());
let mut engine = Engine::new(pack, Box::new(MemoryStateStore::default()), env.clone());
let mut engine = Engine::with_config(pack, store, env, EngineConfig::from_yaml(&cfg)?)?; // ConfigError on bad mutes/lists

let actions: Vec<AlertAction> = engine.process(&event);  // Opened / Updated / Closed / Suppressed (/ Digest on tick)
let actions = engine.tick(env.now());                    // absence, re-notify, auto-close, expiry, digests
for a in &actions {
    for r in a.routes() { /* r.destination, r.reason, r.alert */ }
}

// The whole editable configuration from one versioned document (see "Reload" below).
let document = ConfigDocument::parse(&yaml_or_json)?;   // or ConfigDocument::from_config(v, rules, &config)
engine.check_config(&document)?;                        // validate only
let report: ReloadReport = engine.reload(&document)?;   // all or nothing (but see report.rejected); deliver report.actions
engine.active_version();                                // Some("42")

// Operations.
engine.add_mute(MuteSpec { .. })?;  engine.remove_mute("mute-id");   // -> bool
engine.add_maintenance(MaintenanceSpec { .. })?;
engine.set_rule_enabled("info.commodity-scanning", false);
let actions = engine.replace_rules(new_pack); // keeps state of unchanged (id, version, kind);
                                             // closes alerts of removed rules
let closed: Option<AlertAction> = engine.close_alert("alr_…");
engine.open_alerts(); engine.alert(id); engine.stats(); engine.state_store_stats();
engine.suppression_reports(); engine.suppression_report("mute", "mute-id");

// Destinations with rate limits and digests.
engine.destination_stats();           // BTreeMap<String, DestinationStats>
engine.held_notifications();          // notifications waiting for a digest, per destination
let digests = engine.flush_digests(); // Vec<AlertAction::Digest> (shutdown, operator)

// First-seen memory: export/import for any store that can enumerate (StateStore::scan).
let export: StateExport = engine.export_state(1_000_000)?;
let report: ImportReport = engine.import_state(&export, ImportMode::Merge)?; // or Overwrite, Replace
// Database-backed memory: a bounded cache in front of the database.
let store = CachedStateStore::with_backend(CacheConfig::default(), Box::new(my_backend)); // StateBackend
let store = CachedStateStore::new(CacheConfig::default()); // caller persists asynchronously:
let writes: Vec<StateWrite> = engine.take_state_writes(1_000); // persist; on failure:
engine.requeue_state_writes(writes);
engine.warm_state("first_seen/high.new-malware-family", rows)?; // cold start from the database
engine.flush_state()?;               // synchronous backend flush

// Restart without losing windows, sequences, absence clocks, open alerts, mutes, accounting.
let json = engine.snapshot().to_json()?;
let report: RestoreReport = fresh.restore(EngineSnapshot::from_json(&json)?)?;

// Dry run / back-test over a recorded stream.
let report: BacktestReport = backtest(&pack, &config, events /* IntoIterator<Item = Value> */, &BacktestOptions::default())?;
let report = backtest_ndjson(&pack, &config, reader, 1 << 20, &BacktestOptions::default())?;
```

Main types: `Rule`, `RuleKind` (`Match`, `Threshold`, `Sequence`, `Absence`, `FirstSeen`),
`Condition`, `Template`, `Alert` (id, rule id + version, severity, title, summary, tags,
entities, evidence `EventRef`s, first/last seen, count, event count, dedup key, status,
notifications, `previous_alert`), `Entities` (decoy, session, actor, source, vulnerability,
token, user, artifact, sensor), `AlertAction`, `RoutedAlert`, `NotifyReason`,
`SuppressedFiring`, `SuppressionReport`, `StateStore` (trait), `MemoryStateStore`,
`CachedStateStore` + `StateBackend` + `StateWrite` (database-backed memory), `StateExport`
(`export_store` / `import_store`), `FireMode` (threshold `fire:`), `CalendarSpec`
(maintenance `calendar:`), `RateLimitSpec`, `DigestSpec`, `Digest` (`AlertAction::Digest`),
`DestinationStats`, `EngineStats`, `RuleStats`, `Limits`, `EngineConfig`.

`process` and `tick` take `&mut self`; one engine per worker. `StateStore` is synchronous and
`Send` so a persistent implementation can sit behind it.

## Engine configuration (descriptor reference)

`EngineConfig` deserialises from YAML (`EngineConfig::from_yaml`, unknown keys rejected).
Every key is optional; defaults shown.

```yaml
time_field: "@timestamp"
allowed_lateness: 5m          # events older than window + lateness are late (counted, dropped)
max_future_skew: 5m           # timestamps further in the future are clamped to the clock
auto_close: 24h               # or never; per-rule `auto_close` overrides
renotify: [15m, 1h, 4h, 1d]   # escalating intervals, the last repeats; per-rule override
max_mute: 30d                 # longest mute accepted
mute_clock_tolerance: 5m      # over max_mute by this much is still accepted (clock lag)
ignore_datasets: [rshoney.alert]   # never alert on our own alerts
emit_silent_updates: true     # emit Updated actions that route nowhere (console refresh)
update_burst: 8               # Updated actions of one alert (re-notifying nobody) sent at once
update_interval: 1s           # then one per interval, with the alert as it is; 0 burst: all
exclusive_across_events: true # an open lower alert of an exclusive group closes as `superseded`
                              # when a more severe rule of the group fires for the same activity
entity_fields:                # where entities are read from (lists of paths per kind)
  decoy: [rshoney.decoy.id]
  session: [rshoney.session.id]
  actor: [rshoney.actor.id]
  source: [source.ip]
  vulnerability: [rshoney.attribution.vuln]
  token: [rshoney.honeytoken.id]
  user: [user.name]
  artifact: [rshoney.artifact.id]
  sensor: [rshoney.sensor.id]
scope_fields: { decoy: rshoney.decoy.id, sensor: rshoney.sensor.id, sensor_group: rshoney.sensor.group }
suppression_lists:            # defaults: own-tooling and known-scanners, see below
  - id: own-tooling
    kind: own_tooling         # or known_scanner
    reason: "Our own scanners and validation tooling"
    when: { any: [ { field: rshoney.attribution.source_class, eq: own_tooling },
                   { field: rshoney.source.own_tooling, eq: true } ] }
    max_severity: high        # never hides critical (default high)
    except_rules: []
mutes:                        # reason and expiry mandatory, expiry ≤ max_mute (+ tolerance)
  - id: noisy-test
    reason: "Load test on dcy_web3, CHG-1234"
    created_by: alice
    scope: global             # or { rules: [low.bruteforce-generic] }
    when: { field: rshoney.decoy.id, eq: dcy_web3 }   # optional
    starts_at: 2026-12-15T08:00:00Z                    # optional
    expires_at: 2026-12-15T18:00:00Z
    max_severity: medium      # optional: only hide up to this severity
    silent: false             # true: hides nothing, the alert is raised and notifies nobody
maintenance:                  # per decoy / sensor / sensor group; one-off or repeating
  - id: weekly-rebuild
    reason: "Weekly decoy rebuild"
    decoys: [dcy_web1]
    sensors: []
    sensor_groups: [dmz-paris]
    start: 2026-12-20T02:00:00Z
    end: 2026-12-20T03:00:00Z
    repeat_every: 7d          # optional; requires `until`
    until: 2027-06-30T00:00:00Z
destinations:                 # defaults below
  - { name: siem,   min_severity: medium,   notify_on: [opened, renotified, closed] }
  - { name: chat,   min_severity: high,     notify_on: [opened, renotified] }
  - { name: paging, min_severity: critical, notify_on: [opened, renotified] }
  # also: enabled, rules: [...], exclude_rules: [...], when: <condition on the alert JSON>
limits:
  max_groups_per_rule: 10000      # threshold/sequence groups per rule (LRU)
  max_entries_per_group: 1000     # sliding-window entries per group (≥ threshold kept)
  max_events_per_step: 16         # buffered events per sequence step and group
  max_absence_groups: 50000       # watched absence groups per rule (full = refuse new)
  max_open_alerts: 50000          # open alerts (full: least severe first, see below)
  max_evidence: 20                # EventRefs per alert (first half kept, rest rolls)
  max_entities_per_kind: 50
  max_suppressed_samples: 50      # per suppression report
  max_suppression_reports: 10000
  max_values_per_field: 256
  max_field_bytes: 65536
  max_key_part_bytes: 256
  max_title_bytes: 256
  max_summary_bytes: 2048
  max_closed_index: 50000         # dedup keys remembered to link reopened alerts
```

Calendar maintenance windows, per-destination rate limits and digests:

```yaml
maintenance:
  - id: monthly-patch         # calendar recurrence: start/end delimit when occurrences may start
    reason: "Patch night, first Sunday of the month"
    sensor_groups: [dmz-paris]
    start: 2027-01-01T00:00:00Z
    end: 2027-12-31T00:00:00Z
    calendar:
      weekdays: [sunday]      # monday … sunday (or mon … sun)
      nth: [1]                # first (1..5) or from the end (-1 = last); needs weekdays
      months: []              # 1..12, empty = every month
      days: []                # 1..31 or -1..-31 (from the end); all given selectors must match
      at: "02:00"             # local start time, HH:MM[:SS]
      duration: 3h            # 1m to 7d
      time_zone: Europe/Paris # IANA name from the bundled database (not Etc/Unknown or Factory), or
      # utc_offset: "+01:00"  # a fixed offset; default +00:00; not both
destinations:
  - name: email
    min_severity: low
    rate_limit:               # at most `max` notifications per `per`
      max: 20
      per: 1h
      window: sliding         # in any period of `per` (max ≤ 10000); default fixed
      overflow: digest        # or drop (counted); default digest
      exempt_min_severity: critical   # never rate limited at or above; default critical, null = none
    digest:                   # hold notifications and release them together
      every: 1h               # ≥ 1m, counted from the first held notification
      immediate_min_severity: high    # optional: delivered at once (still rate limited)
      max_items: 100          # alerts listed per digest (1..1000), most severe first
```

**Time zones.** In a named zone the start of a calendar occurrence follows the wall clock
through daylight-saving changes, and `duration` is elapsed time. A start the clocks skip
happens the length of the gap later (02:30 becomes 03:30); a start shown twice happens the
first time. The database is compiled in (`jiff-tzdb`): updating the dependency updates it.

**Reload.** A `ConfigDocument` holds `version` and five sections, all mandatory: `rules` (a
rule pack), `destinations`, `suppression_lists`, `mutes` and `maintenance`, in the forms
above (YAML or JSON, at most 8 MiB). `reload` validates everything first and reports every
problem; on error the engine keeps what it had, version included. The one exception is an
invalid mute: it alone is left out, listed in `ReloadReport.rejected` (location and
message), and the rest applies, because leaving a mute out can only mean more alerts. A
caller that must not accept a partly valid document uses `check_config`, which fails on it
too, and every caller should surface `rejected`. On success `reload` swaps all five at once. Open alerts, the state of rules whose id, version and kind are unchanged (bump
`version` when you change a rule), suppression accounting, rate-limit windows, held digests
and first-seen memory survive; alerts of removed rules close, and notifications held for
removed destinations come back, in `ReloadReport.actions`. Expired mutes and finished
windows in the document are skipped, not errors. Limits, timing and entity fields stay
those of `EngineConfig`.

The document is authoritative: run-time `add_mute`, `add_maintenance` and
`set_rule_enabled` last until the next reload. At start, call `reload` **before**
`restore`: `restore` then keeps the document's mutes, windows and enabled flags, and brings
back only state and accounting (the other order loses the state of rules that are not in the
pack the engine was built with).

**Processing order** for each firing: suppression lists → maintenance windows → mutes (a
firing is recorded under every suppression that matches) → exclusive groups (within one
event, only the most severe rule of a group survives; the rest are counted as superseded) →
deduplication into an open alert → routing. Suppressed firings are returned as
`AlertAction::Suppressed`, counted per rule and per suppression, and queryable with samples
(`suppression_reports`), so a mute never hides the fact that something was hidden.

A **silent mute** (`silent: true`, "raised but not notified") is not one of those: the firing
goes on to deduplication, the alert it opens or updates carries `silenced: true`, and it is
routed to no destination, neither at once nor in a digest. The mark follows the latest
firing: once the mute is over, the next firing clears it. A muted firing counts for nothing
in the notification schedule (`notifications`, `last_notified_at`), so that the mute hides
only what it matches (exclusive groups included, below):

* an alert opened under it has `notifications: 0`, and the first firing no mute covers
  notifies it at once, routed as `opened` (the action is a re-notification);
* a firing still waiting for its re-notification is sent when due, although a muted one
  came after it;
* whoever was told an alert opened is told it closed.

## The console's records (`console`)

`console::values` reads the values of the known-scanner and allow lists, for the API that
stores them and the workers that apply them: one function each, one stored form (`network` →
`address/prefix`, `name` → lower case, `digest` and a hexadecimal `fingerprint` → lower case),
and `MAX_LIST_ENTRIES`. `covered` says what a stored network may have meant: both readings of
an IPv4-mapped value, and nothing known for a network at `::` with a prefix of 1 to 95, which
is what `::ffff:192.0.2.0/24` was once stored as. Such a value is refused on a new write.

rsh-api stores what analysts configure and rsh-workers gives it to the engine; both use the
same conversion, so what the API accepts is what the engine is given.

* A stored rule is already a rule of a pack.
* `destination_of` turns a stored notification route into a destination, and
  `maintenance_of` a stored maintenance window into a window.
* A suppression is a filter over the console's alerts. Only what is known when a rule fires
  can be applied: rule, severity, source address, decoy, session, actor (`MatchField`). The
  API turns the filter into a `Matcher`, and `mutes_of(matcher, pack, entity_fields)` turns
  that into mutes: the rule and severity terms are decided per rule of the pack, the rest
  becomes the `when` of the mute. One rule cannot be hidden by a filter it does not match.
  A matcher nested deeper than `MAX_MATCHER_DEPTH` (24) covers nothing.
* `RunReport` is what one engine instance says it runs: the load time, the revision of each
  console rule, the destinations alerts reach (name and sink kind), and why a set was refused.
  Workers write it to the namespace `REPORT_NAMESPACE` with a time to live; rsh-api reads it.

**Routing**: a destination receives an alert action when it is enabled, the severity is at
or above its floor, the reason (`opened`, `renotified`, `updated`, `closed`) is in
`notify_on`, the rule passes `rules`/`exclude_rules`, and its optional `when` matches the
alert serialised as JSON.

**Exclusive groups across events** (`exclusive_across_events`, default on): each alert of a
rule with `exclusive` records its group and an activity key (the hash of the rule's
`exclusive.by` values, or of its deduplication values). When a firing of the group arrives
while a more severe alert of the group is open for the same activity, the firing is
superseded (counted, dropped). When it opens or updates an alert, the less severe open
alerts of the group for that activity close with reason `superseded` and
`superseded_by: <alert id>`. A silently muted alert or firing supersedes and closes muted ones
only, within one event and across events: the unmuted rule of a group is raised and told
although a more severe one is muted. An open alert whose latest firing is muted still
supersedes while an unmuted one of it is recent (`unmuted_at`), within its re-notification
interval, or always if it is never re-notified: a mute on one source of two does not make the
lower alert open and close at each event. Each alert is judged as the current event leaves it,
so the order of the rules in the pack changes nothing. The default `exploit` group shares its deduplication key
(the vulnerability), so a medium "product we run" alert closes when the high "exposed
assets" alert opens for the same vulnerability.

**Rate limits and digests**: routes that pass the filters above then meet the destination's
`digest` (held unless at or above `immediate_min_severity`) and `rate_limit` (beyond `max`
per `per`: held for a digest or dropped). A `fixed` window is opened by the first
notification after the previous one ended, so up to `2 × max` can pass around a boundary;
`sliding` never passes more than `max` in any `per`, and releases what it held as one digest
`per` after the first was held. Held notifications are folded one item per alert
(latest state, count per reason) and released on `tick` as `AlertAction::Digest` when the
digest period (or, without a digest schedule, the rate-limit window) ends. Counters per
destination: `destination_stats()`. `Engine::route` stays pure routing (no throttle).

**What full caps give up**, and where it shows (`EngineStats`, all monotonic and safe to
export as counters):

| Full table | What is given up | Counter |
|---|---|---|
| open alerts (`max_open_alerts`) | lowest severity first, least recently updated within it; an alert less severe than everything open is announced (`opened`) and closed at once (`evicted`) | `open_alerts_evicted` |
| rule groups (`max_groups_per_rule`, `max_absence_groups`) | threshold and sequence: least recently used group; absence: the new key is refused | `groups_dropped` (per rule: `groups_evicted`, `groups_refused`) |
| suppression reports (`max_suppression_reports`) | retired suppressions, unused longest first; those in force are kept | `suppression_reports_dropped` |
| rate limit with `overflow: drop` | the notification | `notifications_dropped` (per destination: `dropped`) |
| digest (`max_items`) | the least severe listed alert gives way to a more severe one; critical alerts are listed beyond `max_items`, up to 1000 | `digest_alerts_omitted`, `Digest.omitted` |

**Rules removed while a worker was down**: `restore` keeps their open alerts and the next
`tick` closes them with reason `rule_removed`.

## Default pack

| Rule | docs/05 §6 bullet | Fires when | Dedup |
|---|---|---|---|
| `crit.internal-decoy-interaction` | Critical 1 | `decoy.exposure = internal`, a source IP, not twin/honeytoken/triage/containment/alert datasets, not own tooling or a declared scanner | decoy, source IP |
| `crit.honeytoken-production-use` | Critical 2 | honeytoken `action = tripped`, `observed_on = production` | token, observed system |
| `crit.credential-confirmed-valid` | Critical 3 | `credential.confirmed_valid = true` | user, domain |
| `crit.novel-exploit-confirmed` | Critical 4 | `triage.status = confirmed` | triage id |
| `crit.containment-breach` | Critical 5 | `containment.breach = true` (re-notify 5m/15m/1h, never auto-closes) | decoy or sensor |
| `high.targeted-branded-decoy` | High 1 | `exposure = external_branded`, `source_class = targeted` | actor or IP, decoy |
| `high.execution-then-manual` | High 2 | sequence within 1 d per actor (or IP): stage `execution`, then stage `interactive` or a command from a `hands_on_operator` | actor or IP |
| `high.new-malware-family` | High 3 | first time an `artifact.family` value is seen | family |
| `high.exploit-exposed-assets` | High 4 | a vulnerability, stage trigger…interactive, `estate.exposed_assets ≥ 1` (group `exploit`) | vulnerability |
| `med.known-exploit-product-run` | Medium 1 | a vulnerability, `estate.product_run = true` (group `exploit`) | vulnerability |
| `med.known-exploit-exposure-unknown` | Medium 1 / Low 1 | a vulnerability, no `estate.product_run` at all (group `exploit`) | vulnerability |
| `med.credential-real-usernames` | Medium 2 | credential event with `credential.directory_match = true` (group `credential`) | decoy |
| `med.novel-candidate` | Medium 3 | `triage.status = candidate` | triage id |
| `low.known-exploit-product-not-run` | Low 1 | a vulnerability, `estate.product_run = false` (group `exploit`) | vulnerability |
| `low.bruteforce-generic` | Low 2 | ≥ 10 credential events in 10 min per source IP and decoy, no directory match (group `credential`) | source IP, decoy |
| `info.commodity-scanning` | Informational 1 | `source_class = commodity_bot`, no vulnerability, not a credential event (no re-notify) | source IP |
| `info.research-scanner` | Informational 2 | `source_class = research_scanner` or `source.known_scanner` (no re-notify) | AS organisation or IP |

The default `known-scanners` suppression list hides research-scanner traffic up to high
severity from every rule except `info.research-scanner`, so a research scanner collapses into
one informational alert per organisation instead of feeding the exploit rules; it never hides
a critical. The default `own-tooling` list hides our own tooling up to high.

**Unknown exposure.** docs/05 §6 has a row for products we run (medium) and one for products
we do not run (low), and no row for "we cannot say". The pack never takes a missing answer for
"not run": the low rule needs `product_run: false`, and an exploit without an answer raises
`med.known-exploit-exposure-unknown` at medium, whose title says so. Rating it medium is this
pack's choice; a team without an inventory can lower that one rule. A flaw that moves from
unknown to run raises the alert of the other rule (one alert per rule and vulnerability).

### Fields the default pack expects

From the rsh-core event schema (present today): `@timestamp`, `event.dataset`, `source.ip`,
`source.as.organization.name`, `user.name`, `user.domain`, `rshoney.decoy.{id, exposure,
persona, profile}`, `rshoney.session.id`, `rshoney.actor.id`, `rshoney.sensor.id`,
`rshoney.attribution.{source_class, stage, vuln}`, `rshoney.artifact.id`,
`rshoney.honeytoken.{id, kind, action, observed_on, observed_system, planted_decoy,
planted_session}`.

**Expected from an upstream stage** (the corresponding rules stay silent until one sets them;
`rshoney.estate.*` is set by rsh-workers when it has the exposure documents, and its absence
is the "unknown" case above):

| Field | Type | Producer (assumed) | Used by |
|---|---|---|---|
| `rshoney.source.declared_scanner` | bool | enrichment (declared internal scanners) | crit.internal-decoy-interaction |
| `rshoney.source.known_scanner` | bool | enrichment (research-scanner lists) | info.research-scanner, known-scanners list |
| `rshoney.source.own_tooling` | bool | enrichment | own-tooling list |
| `rshoney.credential.confirmed_valid` | bool | credential intelligence | crit.credential-confirmed-valid |
| `rshoney.credential.directory_match` | bool | credential intelligence | med.credential-real-usernames, low.bruteforce-generic |
| `rshoney.triage.{id, status}` | string; status `candidate`, `confirmed`, `dismissed` | novelty triage | crit.novel-exploit-confirmed, med.novel-candidate |
| `rshoney.containment.{breach, detail}` | bool, string | containment monitor | crit.containment-breach |
| `rshoney.artifact.family` | string | malware pipeline | high.new-malware-family |
| `rshoney.estate.product_run` | bool, absent when unknown | exposure correlation (docs/06 §4.4): rsh-workers reads it from the `estate_exposure` documents | the three known-exploit rules |
| `rshoney.estate.exposed_assets` | integer, absent when unknown | exposure correlation (as above) | high.exploit-exposed-assets |
| `rshoney.sensor.group` | string | sensor metadata | maintenance windows by sensor group |

`rshoney.novelty` in rsh-core is a numeric score; the triage decision needs its own block.
Field names are configuration, not code: a different producer naming is a rule-pack change.

## Behaviour guarantees

* **Hostile input**: no panics on any JSON (property-tested with arbitrary documents and
  arbitrary rule files); every string operation is capped; regexes are linear-time;
  template output strips control and bidi characters; no I/O, no shelling out.
* **Bounded memory**: every table has a cap (above) with eviction or refusal, and every
  eviction, refusal, late event and clamped timestamp is counted (`EngineStats`,
  `RuleStats`, `StateStoreStats`).
* **Event times**: an instant outside years 0000–9999 in UTC is moved to the nearest end,
  so no event can make a snapshot unreadable.
* **Deterministic**: time and alert ids come only from `rsh_base::Env`; under `TestEnv` the
  same input gives the same output. Iteration orders are `BTreeMap`/LRU-ordered.
* **Snapshot/restore**: windows, sequences, absence clocks, open alerts, closed-key index,
  mutes, maintenance windows, suppression accounting, rate-limit windows and held digests,
  counters, and (for `MemoryStateStore`, and `CachedStateStore` without a backend)
  first-seen memory. State of a rule is restored only when id, version
  and kind still match; the report lists restored and dropped rules.
* **Back-test**: replays a recorded stream on a simulated clock (ticks every minute of event
  time by default), with rules force-enabled, and reports per rule: matches, firings, alerts
  opened/updated/closed, suppressed (by which suppression), superseded, notifications per
  destination, per-day counts, peak hour, samples.

## Verified against a real system, and not

Nothing in this crate has been verified against a real system: there is no external
protocol or product to mimic. The rule semantics are tested against hand-written
expectations derived from docs/05 §6, docs/06 §3–4 and docs/07 §8. The one outside reference is for time
zones: 1,776 instants around the offset changes of eleven zones (2026–2029) agree with
Python's `zoneinfo` over the host's tzdata 2026f (`tests/fixtures/make_zones.py`). The default pack's
mapping of each §6 bullet to concrete fields is an interpretation (see `references:` in each
rule); its noise level on real traffic is unknown until a back-test over recorded production
streams. Default limits and intervals (re-notify, auto-close, lateness) are judgement calls,
all configurable.

## Tests

```sh
cd crates/rsh-alert && cargo test
```

Unit tests per module (conditions, paths, durations, templates, windows at boundaries,
sequences out of order and late, LRU, suppression validation, routing); integration tests:
`default_pack` (every default rule positive and negative, exclusive groups, suppression
lists), `rule_kinds`, `lifecycle` (dedup, re-notify, auto-close timelines under `TestEnv`),
`suppression` (lists, mutes, maintenance, accounting), `snapshot` (restore mid-window),
`coalesce` (bounded `Updated` actions under a flood, what is owed across closing and
restore, and `tests/fixtures/snapshot-v1.json`, written by the previous version, which still
loads),
`memory` (caps under floods), `review` (removed rules after a
restore, lagging clock, invalid mute, report cap, hostile times, digest and eviction order,
drop counters), `backtest` (two-day generated stream), `properties`
(proptest: arbitrary events, arbitrary and structured random rule files, bounded time),
`zones` (named time zones and daylight saving), `rate_limit` (fixed and sliding), `reload`
(versioned documents).

## Known gaps

* First-seen memory is bounded; after eviction a value can be reported as new again.
* An `Updated` action still carries a full alert clone, and so does each destination it
  routes to. `update_burst` and `update_interval` bound how many of them one alert sends; a
  flood spread over very many alerts costs up to `update_burst` copies per alert, and then
  one per alert per interval (bounded by `max_open_alerts`). A held-back update is delayed
  until the engine is ticked, so it can reach a destination that asked for updates later
  than the firing by up to the interval plus the caller's tick period.
* `StateStore` stays synchronous. A database is reached through `CachedStateStore`, either
  with a synchronous `StateBackend` (read-through on a miss) or by the caller draining
  `take_state_writes` with its own asynchronous client; without a backend, a cold start
  must `warm_state` from the database or first-seen values can be reported again.
  Enumeration for `export_state` needs `StateStore::scan` (implemented by the memory and
  cached stores, and by a backend that implements `StateBackend::scan`).
* One-off and `repeat_every` windows are instants; only `calendar` windows know local time.
* The time-zone database is the one compiled in: a government's late change of rules needs a
  new build.
