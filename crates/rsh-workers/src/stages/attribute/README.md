# Stage `attribute`

Attribution (docs/06 §4): which flaw an event exploits and how far it went, which technique
and tool, what kind of source sent it, and which known actor. It adapts work items to
**rsh-attrib**. Without a configuration section it passes events through unattributed (one
`warn` log at registration).

| | |
|---|---|
| Partition | `source`: every session and every event of a source reach one lane, in order |
| Order | after `enrich`, `credentials`; before `sessionise` (`novelty` follows in the same segment) |
| Needs | `event`, `normalised`, `source_context`, `fingerprints`, `credential_protected` |
| Produces | `attribution` |
| Budget, failure | 500 ms; `SKIP` (the event goes on unattributed, counted as a failure) |

## What it consumes

- the parsed event: protocol, decoy profile (`name@version`), method, target as sent, request
  headers (plus `user_agent.original`), body length and digest, status, version, command lines
  (`process.command_line`, SSH exec, line protocols, database statements, directory filters),
  user name and mechanism of a credential attempt, connection facts, the profile route and
  response source;
- canonical forms (`annotations.normalised`): decoded variants of `url.path`, `url.query`,
  `url.original` and `rshoney.http.raw_target`, matched by rules alongside the raw value;
- fingerprints (`annotations.fingerprints`, then the event's `ja3`, `ja4`, `hassh`, `ja4h`,
  header order);
- the source annotation of `enrich`: list-based class (taken as is), ASN, reverse DNS (only a
  forward-confirmed name counts for list membership).

The secret of a credential attempt is never read: the event no longer carries it after
`credentials`, and this stage does not look for it elsewhere. Rules on `credential.password`
therefore never match here.

## What it writes and emits

- `rshoney.attribution`, merged with what the producer wrote: `vuln` and `technique` are
  unions (the producer's first; only CVE-shaped identifiers and `T1234[.567]` techniques, 16 at
  most), `stage` is the furthest of both, `tool` and `confidence` are replaced only by a value
  the stage found, `source_class` by the classifier's decision (the enrich class, when set,
  wins). A field the stage evaluated and found nothing for is written `null` only when the
  producer had nothing either.
- `rshoney.actor` when the source belongs to a known actor (valid `act_…` id, confidence in
  [0, 1]; anything else is ignored).
- `annotations.ext`: the full `rsh_attrib::Attribution` (contributions, findings, tools), read
  by `novelty`.
- `DerivedRecord::Finding` through `item.derive` (keys `<event key>/attribute/finding/<n>`),
  published when `findings.publish`:

| kind | when | severity |
|---|---|---|
| `exploit_attempt` | a finding naming a vulnerability, at or above `min_confidence` (or certain), new in the session or at a further stage | by stage (`findings.severity`) |
| `signature_match` | the same for a rule that names no vulnerability | by stage |
| `stage_advanced` | the session's furthest stage advanced | by the new stage |
| `tool_identified` | a tool first identified in the session | `severity.none` |
| `source_classified` | the classifier's class of a source changed | `severity.none` |

Details carry identifiers, stages, confidences, contribution labels (`source:id`) and
references, never request excerpts. Summaries cap attacker-influenced text.

## Configuration (`stages.attribute`)

Unknown keys are errors; every key has a default. Files are read and compiled once, at
registration; `--check` reports every mistake (missing or oversized files, unknown rule
fields, regexes over rsh-attrib's size limits, bad actor ids or networks, ranges).

```yaml
stages:
  attribute:
    rules: [/etc/rshoney/attribution/]   # signature and tool files or directories (rsh-attrib SIGNATURES.md)
    templates: []                        # directories of community scanner templates
    template_reader: {}                  # rsh_attrib::TemplateConfig
    attributor: {}                       # rsh_attrib::AttributorConfig: limits, combine, ids, thresholds
    classifier_file: null                # YAML rsh_attrib::ClassifierConfig (lists and thresholds)
    actors_file: null                    # YAML: version: 1, actors: [{id: act_…, confidence, cidrs: [...]}]
    findings:
      min_confidence: 0.5
      max_per_event: 8                   # more are dropped (metric findings_dropped)
      publish: true
      stage_advanced: true
      tool_identified: true
      source_classified: true
      severity: { none: informational, check: low, trigger: medium,
                  payload_delivery: high, execution: high, interactive: critical }
    state:
      max_sessions: 20000                # per lane
      max_sources: 20000                 # per lane
      session_idle_secs: 1800            # event time
      source_idle_secs: 3600
      max_reported_per_session: 64
      max_set: 64                        # decoys, behaviours, exploits per source
      max_user_agents: 8
      max_user_agent_chars: 256
```

Without a section (or with nothing to do: no rules, classifier, actors or lookup) the stage
logs one warning at registration and passes events through untouched.

`Services` hooks (checked by `TypeId`): `Arc<rsh_attrib::Attributor>` replaces the rule files,
`Arc<rsh_attrib::Classifier>` the classifier file, and an actor lookup
`Arc<dyn Fn(&str) -> Option<(String, f64)> + Send + Sync>` (source address → actor id and
confidence; called per event, must answer from memory) is asked before `actors_file`.

## State, caps and checkpoints

Per lane, two maps, each bounded with an explicit policy; overflow is counted in
`rsh_workers_stage_counter_total{stage="attribute",name=…}`:

- **sessions**: rsh-attrib session state (multi-step rules, tool indicators, timing, furthest
  stage) and the finding keys already raised. Full: the least recently active session goes
  (`sessions_evicted`); idle for `session_idle_secs`: dropped (`sessions_expired`); a full key
  set refuses new keys (`reported_overflow`).
- **sources**: the class decided last for a source (a change is reported once) and its request
  count. Same policy (`sources_evicted`, `sources_expired`). The classifier's features come
  from the feature trackers (one per session, below), not from an aggregate over a source's
  sessions; the per-source sets of earlier versions are only read from old checkpoints.

Eviction order is `(last activity, key)`: independent of hash order, so a restored lane evicts
as the original would. `snapshot` writes both maps as JSON in key order (session states
through rsh-attrib's `SessionSnapshot`, which names rules by id, so a changed rule set drops
only the progress of rules that no longer exist); `restore` re-applies the current caps,
most recent first. Other counters: `attributed`, `actor_attributed`, `findings`.

## Late and out-of-order events

The lane clock is the latest event time seen (`sessionise::activity_time`: ingestion time for
events flagged with a skewed clock); it never goes back. Windows expire on that clock, in
`process` and on ticks. Events are processed in arrival order per source. A late event joins its
session if the session is still held and starts a fresh session state otherwise (a rule
started before the expiry does not complete). Inside a session, rule steps are taken in arrival
order and `within_ms` windows compare the events' own times by absolute difference. Ticks only
expire on the lane clock, so they do not change what a replay produces.

## Verified, assumed, gaps

Verified by `tests/it/stage_attribute.rs`, run with `cargo test --test it stage_attribute::` (illustrative fixtures under
`tests/fixtures/stage-attribute/`, all marked UNVERIFIED): schema-valid events, merge with the
producer's attribution, findings and their keys, once-per-session reporting, multi-step rules
across a restart, kill/restart equality on the in-memory bus (with restarts from lane state),
caps and expiry counters, the services hooks, pass-through without a section, `--check`
errors, no clear secret in events, records or metrics, and no panic on arbitrary strings,
headers, nested JSON in `rshoney.response.extra` and arbitrary bus bytes.

Assumed, not verified against a real system: every rule, tool profile, classifier list and
actor in the fixtures; the severity map; that `rshoney.response.route` and
`response.extra["pack"|"stage"]` name the pack route and stage as rsh-attrib expects.

Gaps: no request bodies (the event keeps only length and digest), so `http.body` and
`http.args` rules see nothing; classifier features `adaptation_events`, `org_specific_names`
and `automatic_follow_up` are not computed; IDS alerts are not passed (no field carries them
yet); rarity of a source across lanes is per lane; the session finding keys are not shared
with `sessionise`'s session record.

Feature trackers: one rsh-attrib `FeatureTracker` per session (or per
source address for events without a session), `state.max_feature_trackers` per lane, fed
with every observation, its attribution, the decoy's response (HTTP response headers, line
protocol reply code and text, bounded by the extractor's `max_response_bytes`), the
source's ASN and reverse DNS, and branded decoys; the source is classified with
`classify_tracked`. Class changes are still reported per source, so two sessions of one
source can flip its class back and forth. `org_terms`, `org_domains`, `org_usernames`,
`branded_decoys` and `branded_personas` in the stage section are merged into the classifier
file's `features` (ignored, with a warning, without `classifier_file`). A restore applies the
configured `max_feature_trackers` to the checkpointed trackers (raised or lowered) and drops
the trackers of entries it drops. Tested in `lane/tests.rs` and, across a restart, in
`tests/it/stage_attribute.rs` (`feature_trackers_accumulate_across_a_restart`).
