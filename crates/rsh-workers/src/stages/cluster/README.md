# Stage `cluster` (rsh-cluster)

Feeds rsh-cluster with what each session (or source
address) showed, and turns its changes into link and finding records. Without
`descriptor_file` the stage links nothing and changes nothing (one `warn` log at registration).

## Consumes and emits

| | |
|---|---|
| Needs | `session` (runs after `sessionise` and `visits`) |
| Partition | `Single` (one lane; see below) |
| Sees carriers | yes: closed session records (and closed visits) arrive on carriers from ticks |
| Emits | `DerivedRecord::Link` and `DerivedRecord::Finding` (`stage: "cluster"`), on the item, or on carriers for tick changes |

| rsh-cluster change | Record | Key |
|---|---|---|
| `link_established` | `Link { link_type, from, to, strength, evidence }` | `cluster:<seq>:link_established` |
| a merge, revival, split or end that changes what an identifier means (listed or not) | `Custom { kind: cluster_alias }`, not published, ahead of the change's records (crate README, "Absorbed identifiers") | `cluster:<seq>:alias:<identifier>` |
| any other type listed in the descriptor's `findings` | `Finding { stage: cluster, kind: <type>, severity, subject, summary, detail }` | `cluster:<seq>:<type>` |

`<seq>` is rsh-cluster's change sequence number, part of the engine state, so keys are
deterministic. Link ends are source identifiers: `session:<id>` (unit `session`) or
`source:<ip>` (unit `address`). `link_type` comes from the strongest evidence class of the link
(`link_types`, else `default_link_type`); `evidence` lists the event keys (`evt:…`) and session
record keys behind the link's evidence pairs (at most `max_listed`). A finding's `detail` is the
change event as rsh-cluster serialises it (lists cut to `max_listed`, with `<field>_total`);
its subject names the session or address when the change is about one source.

## Partition: `Single`

A link joins any two units whatever their address, session, decoy or producer, so no
partition key can keep both ends on one lane. rsh-cluster is single-threaded and its results
(actor identifiers, sequence numbers, which change comes first) depend on input order; one lane
sees every item in the pipeline's global order, so a restart, or a replay that brings the
items in the same order, produces the same records
(`kill_and_restart_give_the_same_links_and_findings`; after a crash with several farms the order
may differ, see "Known gaps" in the crate README). The engine runs on a lane clock
(bus time: when items reached the bus, never backwards, advanced on ticks to the tick floor
less `tick_lag_secs`, see the crate README); observations keep their event times. It draws no
randomness.

## Configuration: `stages.cluster`

Unknown keys are rejected; ranges are checked at registration (also under `--check`, which
changes nothing else: registration has no side effect).

| Key | Default | Meaning |
|---|---|---|
| `descriptor_file` | none | Descriptor (below). Absent: pass-through. |
| `source_unit` | `session` | `session`: a source is a session (`session:<id>`); `address`: a source address (`source:<ip>`). |
| `ingest` | `on_close` | `on_close`: one observation per unit when it closes (closed session record; closed visit for addresses); `per_event`: one observation per event, at once. |
| `max_pending` | 10 000 | Open windows; beyond, the oldest (by last arrival) is ingested early (`windows_evicted`). 1..=1 000 000 |
| `max_items_per_window` | 128 | Evidence values per window, 1..=4096 (more are dropped and counted in `items_dropped`, with those rsh-cluster drops itself). |
| `max_value_bytes` | 1024 | Longest evidence value; longer ones are skipped (`values_too_long`). |
| `max_activity_strings` | 32 | Strings per activity set. |
| `pending_ttl_secs` | 86 400 | A window to which nothing arrived for this long (lane time) is ingested on a tick (`windows_expired`). |
| `max_recent` | 100 000 | Units already ingested, remembered so their late events are ingested at once. |
| `settle_budget` | 512 | Sources re-clustered per tick (rsh-cluster `settle`). |
| `maintain_every_secs` | 3600 | Weak-evidence expiry (rsh-cluster `maintain`), lane time, on ticks. |
| `tick_lag_secs` | 60 | On a tick the lane clock advances to at least the tick floor less this. |
| `max_listed` | 32 | Evidence references per link, list entries per finding detail. |
| `publish_links` / `publish_findings` | true / true | Publish on the live feed (always stored). |

### Descriptor (YAML, `deny_unknown_fields`)

```yaml
format: 1
engine: { … }            # rsh_cluster::ClusterConfig (schema 1): strengths, discounts, thresholds,
                         # campaign rules, limits, sketch, output. Absent: rsh-cluster's defaults.
evidence:                # what becomes evidence; everything is off unless named
  fingerprints: { ja3: tls_client, hassh: ssh_client, http_client_headers: http_header_order, … }
  honeytokens: true      # trips → honeytoken_used; emissions and placements → honeytoken_issued
  credential_secret: webshell_secret   # kind for the keyed secret hash (absent: not linked on)
  file_hash: payload_hash
  file_name: dropped_file_name
  callback_address: callback_address
  callback_domain: callback_domain
  tool: tool_identity
  address: true          # source address and /24 (/48)
  autonomous_system: true
  activity: true         # vulnerabilities, techniques, tool, stage, source class, decoy, product,
                         # (user, secret-hash) digests: campaigns and profiles
link_types: { honeytoken: honeytoken_reuse, artifact: shared_artifact, … }
default_link_type: cluster_link
findings: { actors_merged: medium, source_joined: low, campaign_started: low, … }
```

Mapped kinds must be rsh-cluster artifact or fingerprint kinds (infrastructure, behaviour and
honeytoken kinds are refused); `findings` keys must be change types other than
`link_established`; link types are `[a-z0-9_]{1,64}`. Registration also builds an engine, so
whatever rsh-cluster's `validate` refuses (ranges, the "never alone" invariants) is reported.
Illustrative descriptor: `tests/fixtures/stage-cluster/illustrative-descriptor.yaml`.

## Mapping: pipeline data → evidence

| Pipeline data | Evidence |
|---|---|
| `annotations.fingerprints` (enrich), by fingerprint kind | `evidence.fingerprints[kind]` |
| `annotations.token_trips` (enrich) | `honeytoken_used` = placement's `honeytoken_id`, else `placement:<kind>:<n>` |
| a trip whose placement names the planting session | an immediate observation of `session:<planting session>` with `honeytoken_issued` (unit `session`) |
| `rshoney.honeytoken` event, `action: emitted` | `honeytoken_issued` = `rshoney.honeytoken.id` |
| `annotations.credential.secret_hash` (credentials stage, keyed) | `evidence.credential_secret`; and SHA-256(user name, secret hash) into activity credentials |
| `file.hash.sha256`, `file.name` | `file_hash`, `file_name` |
| `rshoney.outbound`: `destination` ip:port, `url.domain` | `callback_address`, `callback_domain` |
| `rshoney.attribution.tool` | `tool` |
| `source.ip`, `source.as.number` | `address` (+ network), `autonomous_system` |
| `rshoney.attribution.{vuln, technique, stage, source_class}`, decoy id and profile | activity |

User agents are not mapped: they are claims, and HTTP header fingerprints carry the client.
No clear secret ever reaches the stage's state or records: credential evidence is the keyed hash
the credentials stage computed (`no_secret_reaches_links_logs_metrics_or_state`).

## State, bounds, persistence

* **Windows** (per open unit: evidence values, activity, address, first/last time) and the list
  of recently ingested units live in the lane snapshot, bounded by `max_pending`,
  `max_items_per_window`, `max_activity_strings` and `max_recent`.
* **The engine** (sources, links, actors, campaigns, operation log, Count-Min sketch) is bounded
  by the descriptor's `engine.limits` (`max_sources`, `max_links_per_source`,
  `max_evidence_per_source`, …) and `engine.sketch`. It is shared through `Services`: register an
  `Arc<parking_lot::Mutex<Option<rsh_cluster::Clusterer>>>` (`ClusterHandle`) and the stage keeps
  its engine there, so analyst operations and explanations elsewhere in the process use the same
  engine (tests read `actor_of` through it). Changes caused by analyst operations are returned to
  their caller, not emitted by the stage.
* **Snapshot** (lane 0, JSON, format 1): lane clock, maintenance time, windows, recent units and
  `rsh_cluster::Snapshot` inline. Restoring replaces the shared engine
  (`windows_and_engine_state_survive_a_restart`). The engine is restored with the descriptor's
  current `engine` configuration; rsh-cluster accepts a different one, and its new thresholds
  apply as sources are re-clustered (the stage does not call `recluster_all`).
* The snapshot grows with the engine, up to its limits; the sketch (`width × depth` counters) is
  a fixed part of it. Under a flood the size stays flat once `max_sources` is reached
  (`state_stays_bounded_under_a_flood_of_sessions`): rsh-cluster then refuses new sources
  (`sources_refused`) because it never forgets a source (its known gap).

Metrics (`rsh_workers_stage_counter_total{stage="cluster",name=…}`): `observations`,
`sources_refused`, `items_dropped`, `regions_deferred`, `windows_evicted`, `windows_expired`,
`late_supplements`, `placements`, `values_too_long`, `links`, `findings`; gauge
`pending_windows`. No label carries input.

## Late, out-of-order events and closed sessions

* `on_close`: a unit is ingested when a session record with `closed: true` arrives (phase
  `closed`, or a later `updated` of a closed session), whether the session closed for
  inactivity or after its connections closed; for addresses, when a closed visit arrives.
  Events of a unit already ingested (late events, `max_recent` remembered) are ingested at once
  as a supplementary observation (`late_supplements`). Windows that never close are ingested
  after `pending_ttl_secs` of lane time, or early when `max_pending` is reached.
* Out-of-order events never move the lane clock back; a window keeps its earliest and latest
  event times whatever the arrival order, each evidence value keeps its own event time, and the
  observation is stamped with the window's latest time. The pipeline delivers items to the
  single lane in its global order, so the results do not depend on lane scheduling.
* `per_event`: every event is ingested at once; nothing waits for closes (the kill-and-restart
  test uses it, since ticks are off there).

## Verified and assumed

Verified by tests (`tests/it/stage_cluster.rs`, run with `cargo test --test it stage_cluster::`, 10 tests): links between sessions sharing a
honeytoken (emission or placement), a rare credential and two fingerprint kinds; no link on the
address alone or on one fingerprint kind (rsh-cluster's caps); late events; findings with
configured severities; windows and engine state across a restart; identical records after
kills; bounded state under a flood; hostile values (proptest); no secret in records, logs,
metrics or state; pass-through without a descriptor; registration errors; a queued analyst
operation applied and written back once, also across a restart. `ops/tests.rs` covers the
queue's paging, restarts, write-back failures and malformed documents against rsh-store's
in-memory store.

Assumed, not verified against a real system: the illustrative evidence mapping (in particular
using the keyed secret hash as `webshell_secret`-class evidence, which relies on rsh-cluster's
population discount to neutralise common passwords) and rsh-cluster's calibration itself.
Sample HTTP events all share the HTTP header fingerprints enrich computes, so an address plus
one such fingerprint kind is enough for a link (two classes, one not infrastructure): expected
rsh-cluster behaviour, worth calibrating on traffic.

## Gaps and requests

* The engine state is persisted inline in the lane snapshot. A separate store (journal plus
  periodic snapshot, as rsh-cluster's `ClusterStore` offers) would keep checkpoints small but
  cannot be made exact without a stage hook called when a checkpoint is committed (to compact the
  journal only up to what the committed checkpoint references): requested.
* `cluster/mod.rs` re-exports only `SPEC` and `registration`; re-exporting `ClusterStageConfig`
  and `ClusterHandle` would let other crates name them (requested; the handle's concrete type
  works meanwhile).
* rsh-cluster forgets sources only by expiry (`maintain` then `expire`, its retention
  settings): until then `max_sources` refuses new ones.
* rsh-cluster can be seeded with population counts observed elsewhere
  (`Clusterer::seed_populations`, how rare a value is); the stage does not call it.
* `behaviour` evidence (command sequences and timing) is not mapped yet: the session summary has
  no ordered command list; a sessionise-side sequence digest would enable it.
* The actor identifiers rsh-cluster assigns (`act_000001`) are not written back to events or
  sessions (`rshoney.actor.id` comes from the attribute stage).
* Analyst operations (`ops`, rsh-store namespace `cluster_ops`): documents `{"id", "actor",
  "expected_revision", "action", "requested_by", "requested_at", "status", "detail",
  "new_actors"}` written by the API with status `pending` are polled every
  `poll_interval_ms`, applied once by the lane that owns the actor, and written back
  `applied` (engine operation id in `detail`) or `refused` (reason in `detail`) after the
  checkpoint holding the outcome commits. A stale revision is refused with the current
  revision, as a decimal string, in `detail`. An undo may name an engine operation id or
  the `id` of an earlier request (resolved through its outcome or its document, keyed by
  `id`; it waits while that request is pending; requests applied before operation ids were
  recorded, or whose document expired, cannot be undone by request id).
* Actor rows carry `cluster_revision:<n>` (one tag, the highest seen), from the
  `actor_revisions` the stage adds to its finding details. Only change types the descriptor
  gives a finding severity write rows, so the tag can lag behind the engine; a request built
  on a lagging revision is refused as stale, with the current revision in `detail`. A poll
  lists one page of `max_keys_per_poll` keys and the next goes on after it; settled documents
  expire after `settled_ttl_secs`. The store must support revisions (both rsh-store stores
  do).
* `maintain()` is followed by `expire()` (sources, links, actors); expiry continues on later
  ticks while work remains.
