# rsh-workers

The data pipeline between the decoys and the security team (docs/06). It consumes farm events
from the bus as untrusted input; validates, normalises and enriches them; protects credentials;
builds sessions and visits; runs the analysis stages; and writes to rsh-store (events in
ClickHouse, records and checkpoints in PostgreSQL, samples read from S3) and to the live feed.
Delivery is at least once from the bus and effectively once in the outputs, in order per key,
and everything is observable.

It is a library (`rsh_workers`) with a thin binary (`rsh-workers`). This crate joins finished
libraries: `rsh-base`, `rsh-core`, `rsh-bus`, `rsh-store`, `rsh-enrich`, `rsh-fingerprint`,
`rsh-credintel`, `rsh-honeytoken`, and the analysis libraries `rsh-attrib`, `rsh-novelty`,
`rsh-cluster`, `rsh-alert`, `rsh-malware`, `rsh-publish`, each behind its stage
(`src/stages/<name>/`, with its own README). Writing a stage: [STAGES.md](STAGES.md).

## Pipeline

```
bus consumers ──► admission ──► segment 1 lanes ──► merge ──► segment 2 lanes ──► … ──► committer
 (fetch on        (per-producer   (partition key      (restores     (another key)            (batches → sinks,
  demand)          round robin,    → lane; ordered     arrival                                checkpoints, then
                   count + byte    within a lane)      order)                                 bus acks)
                   permits)
```

Stage plan (printed by `rsh-workers --check`):
`ingest → normalise → enrich → credentials → attribute → novelty → sessionise → visits →
cluster → malware → alert → publish`. Every stage is always built; an analysis stage without a
`stages.<name>` section runs as a pass-through and logs one warning.

| Stage | Partition | What it does |
|---|---|---|
| ingest | producer | Limits first, then parse, then validate with rsh-core; quarantine with a reason code; producer-sequence gaps, fills and reuse; duplicates; clock sanity (flags, never re-times); per-producer rates. |
| normalise | any | Canonical forms next to the raw values (annotations): percent and other decoding layers with a depth cap, path canonicalisation, header names and values, user-agent and command-line tokens, charset repair flags. Each form points back to its source field. |
| enrich | source | rsh-enrich fast path inline; full path in a bounded side lane with a deadline (late results become `EnrichmentUpdate` records attached to the session); source class and scanner claims; client fingerprints through rsh-fingerprint; honeytoken recognition in credentials, bounded text fields and the request body. |
| credentials | single | rsh-credintel intake for every credential event (keyed hash, seal, detectors, directory match, honey credentials). After it, the event carries only what the protected record exposes; copies of the secret elsewhere in the event, the raw bytes and the canonical forms are redacted. |
| attribute | source | rsh-attrib: vulnerability, attack stage, techniques, tool and actor on the event (`rshoney.attribution`, `rshoney.actor`); findings. |
| novelty | source | rsh-novelty: scores against a baseline shared through `Services` (`rshoney.novelty`); candidate findings. With `store.novelty_baseline.enabled`, each lane hands what it learnt since the last hand-over to a periodic job that merges it into one baseline in rsh-store, which every lane (and the next start) reads. With the store, each lane polls the analysts' verdicts rsh-api writes in the keyed documents (namespace `novelty_verdicts`) and applies those on candidates its engine holds with `Engine::apply_verdict` (state, priors, suppression), once per checkpointed engine state. |
| sessionise | session | Session summaries from transactions; out-of-order, late and duplicate events; sessions across restarts; closes by inactivity, connection close, maximum duration and capacity, with a reason; rate-limited opened/updated/closed records on the live feed. |
| visits | source | Sessions of one source across decoys within a gap window. |
| cluster | single | rsh-cluster: links between sessions and sources, actors and campaigns (created, merged, split, ended) as `Link` and `Finding` records. |
| malware | single | rsh-malware: digests from file events; static triage of the sample read from the object store in a bounded side lane (nothing executed or contacted); verdict findings and indicators. With the store sinks, the object store reads the artifacts bucket and falls back to the captures bucket the farm records into, keeping a copy as an artifact; a sample not stored yet is fetched again for `missing_object_wait_ms`. |
| alert | single | rsh-alert: rule packs over events and records, deduplication, thresholds and sequences; typed `Alert` records (opened, renotified, updated, closed). |
| publish | single | rsh-publish: policy and per-destination decisions, outbox released only after the checkpoint commits, delivery ledger; typed `Publication` records. |

## Guarantees and how they are met

- **Ordering per key.** Items are routed by `hash(key) mod lanes`; a lane is sequential; a merge
  between segments restores arrival order before the next routing. Carriers (records emitted
  outside an event, such as a session closed by inactivity) follow the item that triggered them.
- **Effectively once.** Every output has an idempotency key derived from the event id and raw
  bytes (`evt:<id>:<sha16>`, `<parent>/<stage>/<kind>/<n>`, or a content key for carriers);
  stage randomness comes from an `ItemEnv` seeded by the item, so a redelivery produces the same
  records with the same keys. Messages are acknowledged only after an aligned checkpoint: sinks
  flushed, then stage snapshots committed to the `StateBackend`. Redeliveries already covered
  by a checkpoint are recognised and acknowledged without reprocessing.
- **Reprocessing after a crash.** Redelivered messages may be processed in another order than
  the first time (farms are served in turn), so what the crashed run stored is brought in line.
  Session and visit versions are raised to the latest arrival they contain. A visit takes its
  id from the first session processed, so a replay also closes the other identifiers the
  crashed run could have used (`close_reason` `superseded`, no sessions; only where a row
  exists), and its visit records outrank the crashed run's. An alert about one session takes
  its id from its dedup key, so a second close is the same alert. `tests/it/crash_sim.rs` checks
  sessions, visits and alerts under kills; what can stay behind is under "Known gaps".
- **Back-pressure, bounded memory.** Count and byte permits at admission, bounded queues
  between every pair of tasks, request-driven fetching. A failing sink retries with back-off
  and never drops; the pipeline stops fetching until it recovers.
- **Poison handling.** Retries per the stage's `FailurePolicy`; a quarantined item or a
  contained panic is dead-lettered on the bus with `stage=<name> reason=<code>`, and the lane
  continues.
- **Restart.** Snapshots of every stateful stage per lane (sessions, visits, detector windows,
  pending enrichment, producer sequences, analysis state) through `StateBackend`: rsh-store
  (PostgreSQL keyed documents, chunked, the head written by compare-and-set so a second
  pipeline on the same name fails instead of interleaving), a bus KV bucket (chunked), a file,
  or memory. The checkpoint records the lane count and hash seed; a start with a different
  layout is refused rather than routing restored state to the wrong keys.
- **Durable before acknowledged.** A bus message is acknowledged only after everything derived
  from it is written: the committer flushes both store sinks (each event's insert confirmed by
  rsh-store's ingester; every document and row written) before it commits the checkpoint, and
  acknowledges after the commit. A store outage stalls the committer, admission stops reading,
  and memory stays bounded by `in_flight_max` plus the admission queue; nothing is dropped
  (`store_sinks::an_event_store_outage_stops_the_pipeline_and_loses_nothing`).

## The console's configuration and lists

With a store (`store.kind` other than none) the workers also run what analysts stored through
rsh-api, read from the same PostgreSQL state store: alert rules, notification routes,
maintenance windows, suppressions and mutes, known scanners and the allow-list
(`src/console/`). It is read before the first item, then every `poll_interval_ms`.

**Precedence.** Files stay. A console record replaces the file entry of the same identifier
(rule id, route name = destination name); the others of both are run. Maintenance windows,
suppressions and mutes of the console are added to the file's.

**Applying.** The alert set (rules, routes, maintenance windows, suppressions and mutes) is built
and validated whole, and the engine swaps it between two items of a lane. A set that is refused
(a rule the engine cannot load, a record that cannot be read, more than `max_records` in one of
its collections) changes nothing: the last good one stays, `console_refused` is 1 and the reason,
with the record, is logged and reported (rsh-api serves it as `refused`).

**Restarts.** The alert lane's checkpoint keeps the last set it took (rules, routes reduced to
the fields of a destination, windows and suppressions; no secret), and a restored lane runs it
again before it looks at the store's: a set that is refused, or cannot be read, then changes
nothing. Until a set was ever taken (a first start on a refused set), **nothing is sent to a
destination that has a stored route**, since what the route asks is not known (`not_routed`; a
digest of theirs is dropped and counted `digests_held_back`). Two cases are not covered: a lane
without a checkpoint (no state backend) forgets its set on restart, and a lane that starts with
the store unreadable and nothing restored does not know which routes are stored, and serves the
files' destinations as the files say. With `store.console.enabled` off, a restored lane runs
nothing of what its checkpoint kept of the console, and its next checkpoint keeps none.

The two lists (known scanners and allow-list) are applied apart from that set: a refused set does
not stop a new allow entry from applying. Networks and names are read by the functions the API
writes them with (`rsh_alert::console::values`), so what the API takes is what is applied. The
API takes at most 10,000 entries of each list; the workers read up to 20,000 (`list_bound`), for
what was stored before that limit or written at once through several API instances.

**A record that cannot be read** (one stored before the API checked it) does not stop every
publication: what it might have allowed is held back, and the rest goes on.

| Record | Held back from the feeds |
|---|---|
| a known scanner with an unreadable network, or with none (`network` written for `networks`) | every address and network, and URLs on one, until the scanner expires |
| an unreadable `network` allow entry | every address and network, and URLs on one |
| a `domain` entry written like a name that is not one (`xn--a.example.com`) | that name, every name under or above it, and URLs on them |
| any other unreadable `domain` entry | every name, and URLs on a name |
| a `domain` entry that holds an address or a network | every address and network too |
| a `hash` entry without a known algorithm or with a malformed digest, a `fingerprint` without a method | every file hash, every client fingerprint |
| an entry that does not say its kind, more allow entries than are read | everything |
| more known scanners than are read | every address and network |

An IPv4-mapped network with a prefix under 96 (`::ffff:192.0.2.0/24`) reads two ways: both are
listed, and it is reported. A network at `::` with a prefix of 1 to 95 is unreadable: it is what
such a value was once stored as (`::/24`), so which IPv4 network was meant is not known. Digests
and hexadecimal fingerprints are compared in lower case. The reason for this choice: an entry protects something from being
blocked, a publication cannot be taken back, and holding a value back can. Where a record says
what it is about, the values it cannot concern are still safe to send.

While something is held back, a new indicator it covers is refused (`console_lists_unavailable`)
and one already waiting stays. The publish stage sets the gauge `console_lists_unavailable`;
what is held back and the record at fault are logged, reported (`console_refused` is 1) and
served by rsh-api as `refused` on the allow-list entries, the feeds and the console's alert
records. The labels go on from the lists read. While the store does not answer, the last
records stay.

**Reports.** Each alert lane writes what it runs to the actor-state namespace
`alert_config_reports`: the load time, the revision of each console rule, the destinations
alerts can reach, why a set was refused and what the lists hold back. The report expires after `report_ttl_secs`; a
stopping lane removes it. rsh-api answers `enforced` and accepts routes from the reports of all
live instances. Reports are written, and the records read, by background tasks: a store that does
not answer holds back neither events nor alerts (one report write is in flight per lane at most,
and a failed one is retried an interval later).

**Lists.** A known scanner is labelled by the enrich stage (`rshoney.pipeline.source
.known_scanner`) and marked in the alert stage's view (`rshoney.source.known_scanner`), so the
file's `known-scanners` suppression list applies to it. An allow entry of any category, research
scanners included, only adds the label `rshoney.source.allow_listed` there and suppresses
nothing: writing one needs `feeds.publish`, silencing alerts needs `detection.write` (a known
scanner or a suppression). The publish stage
adds both lists to every feed destination's allow-list. An address on either is not published
to a blocking feed, whoever proposed it. An indicator is held against the lists when it is
accepted, again while it waits, and before every delivery attempt, so a retry, a queue restored
after a restart and the submission that follows a checkpoint are judged alike. One that is
listed by then is taken back (`withdrawn_allow_listed`) and left out of the batch it was in.
Until the lists have been read once, no indicator is submitted: a new one is refused
(`console_lists_unavailable`) and a restored one waits. A send that already succeeded is not
retracted, and an entry is applied only once it has been read (up to `poll_interval_ms`).

**Routes.** The workers deliver through their own `stages.publish.destinations` (at-least-once,
one dead-letter place). A destination that has a console route gets each notification the engine
addresses to it (route's severity, reasons, rules, rate limit and digest), once, and nothing
else (`not_routed`); it can get later notifications of one alert, which a destination without a
route does not. The destination's own `min_severity`, `max_tlp` and opsec filters still apply. A
disabled route sends its destination nothing, engine notices (rate caps) and what was held for
its digest before it was disabled included (that digest is dropped); a notification already
queued for delivery when the route is disabled is still delivered. Deleting the route gives the
destination back what its configuration says, and what the route held for a digest still goes to
that destination alone, also after a restart. A notification that only a route asks for (`updated`, or one
`stages.alert.emit` leaves out) goes to that destination alone.

**Replay** (`rsh-workers replay`) runs what the console holds now and reports nothing.

```yaml
store:
  console: { enabled: true, poll_interval_ms: 5000, report_interval_ms: 5000,
             report_ttl_secs: 30, load_timeout_ms: 10000, max_records: 10000 }
```

`enabled: false` runs the files alone; the instance then reports that it runs no console rule
and offers no destination for a route. rsh-api still stores suppressions and maintenance
windows: they have no effect on such an instance.

## Storage (rsh-store)

`sinks.events: { kind: store }` and `sinks.derived: { kind: store }` write through
`src/sinks/store/`:

- **Events** go through rsh-store's batching `Ingester` (bounded queue, back-pressure, retries).
  rsh-store deduplicates on `(timestamp, event.id)`; an event without an id is stored with the
  pipeline's idempotency key as `event.id`. A write the store refuses for good (an invalid row)
  becomes a `rejected_event` document holding the reason and the already-protected event.
- **Recordings.** The last event of a session, or of a `datagram-summary`, names the manifest
  of its recording (`rshoney.capture.manifest_sha256`). The event sink writes one
  `recordings` row for it (session, aggregate or not, digest, event time, source address,
  and `rshoney.capture.marks_reoffers`: absent from the events of earlier farm nodes, and
  rsh-store deletes no recorded object while a recent row lacks it)
  before it queues the event; a failure fails the write. A redelivery writes nothing. No
  object is read here. rsh-store's jobs list the row and expire, hold and erase recordings
  with it. An event that never reaches the sink leaves its objects unnamed: they are counted
  and never deleted. Upgrade every worker before retention of captures is applied.
- **Derived records** are written as keyed documents (the generic form below) and, where a
  typed rsh-store entity fits, projected onto it. Row ids are UUIDv7 derived from the record's
  idempotency key and time, so a replay writes the same rows; updates are read-merge-write with
  the row's revision (optimistic concurrency, 8 attempts). Analyst changes win: a status an
  analyst set, an assignee, a soft-deleted row are kept.

| `DerivedRecord` | Typed rsh-store entity | Generic form (document kind, mode) |
|---|---|---|
| `Session` | `sessions` row (id = the session id; `capture_sha256` = the recording manifest digest the close event names; a later version replaces an earlier one; the highest alert severity, the resolved actor and the capture are kept; without a resolved actor, the actor the cluster stage made the session a `member` of, the latest membership winning, also when the link is written after the row), and an `objects` row per valid file digest | `session`, versioned by `summary.version` |
| `Visit` | `visits` row (unique `visit_key`, versioned; found by that key, so an earlier event arriving late updates it; a `superseded` record only closes a row that exists) | `visit`, versioned (`superseded`: replaces, never creates) |
| `Finding` (cluster: actor and campaign changes) | `actors`, `actor_links`, `campaigns`, and a `findings` row | `finding`, once |
| `Custom` (cluster: `cluster_alias`) | the `actors` or `campaigns` rows of the identifier are tagged `merged_into:<id>` (or untagged), see "Absorbed identifiers" | `alias`, newest change wins (own namespaces) |
| `Finding` (malware `malware_analysis`) | `objects` (size, severity, `flagged`), and a `findings` row | `finding`, once |
| `Finding` (other stages) | `findings` row, once (detail capped at 16 KiB) | `finding`, once |
| `TokenTrip` | `honeytoken_trips` row; the token `planted → tripped`. The token is the one the trip names, else the single `honeytokens` row the API's keyring minter registered for the trip's kind and placement (`placement = "minter:<n>"`). The row's detail says where the API planted the token, read from the `settings` row `placement-of/<token uuid>` that `rsh-api` keeps: all places under `placed`, and `planted` (decoy, location) only when there is exactly one and the placement directory named none. A token planted before that row existed has neither; the `rshoney.honeytoken` event still takes `planted` from the placement directory alone | `token_trip`, once |
| `Alert` | `alerts`, one row per alert id (first/last seen, occurrences, status); `alert_details` with the same id (sessions, with `sessions_total` and `sessions_cut` when not all are listed, sources, actors, reasons, the decoy and its exposure class from the first session's row; the console's triage fields are never touched, only an engine close sets `closed`; a row of 32 sessions or more from before the cut was recorded stays of unknown completeness, which readers take for cut); the severity of up to 16 of its sessions is raised (`sessions` row, or a `session_severity` document the row reads when written later) | `alert`, once per record |
| `Indicator` | `published_indicators` in the feed `rsh-workers-observed` (disabled, TLP red) | `indicator`, once |
| `Publication` (delivered) | `published_indicators` in the destination's feed, when that feed is a known id | `publication`, once |
| `Link` | `source_links` row (unique `type|from|to`; strength and evidence follow) | `link`, once |
| `Credential` | `credential_records` row, once (record id, observation context, user name, keyed `user_hash`/`secret_hash`/`pair_hash` as `<key id>:<hex>`, secret kind, scheme, length, flags, shape features; never the clear secret nor the sealed material, which stay in the restricted document); purged with `credentials_days` | `credential`, once (90 days) |
| `EnrichmentUpdate` | `enrichment_updates` row, once (source, session, event key, changed fields, ASN, organisation, country, reverse DNS, network classes, allow-listing, the bounded context) | `enrichment_update`, once |
| `Quarantine` | `quarantines` row, once (stage, code, detail, subject, stream position, producer, payload digest and length) | `quarantine`, once |
| `Custom` | none | `custom`, once |
| `Miss` | `miss` and `miss_tally` records of the API (below) | none |
| `Event` | the event store | — |

The generic form is rsh-store's keyed-document table (`actor_state`): namespace
`rsh-workers/<kind>/<shard>` (256 shards), key the hex SHA-256 of the record's entity, value a
JSON envelope `{format: "rsh-workers/doc/1", kind, entity, key, version, record}` with the
tagged record (above 1 MiB, only its digest and length). Nothing in a record chooses a table,
a namespace, a bucket or a key: those come from the record kind and digests. Retention per
kind (`store.sinks.retention`): 400 days by default, credentials 90, delivery ledger 30,
checkpoints and cluster actor mappings kept; aliases are kind `alias`. Other documents: `projection_failure` (a typed
row the store refused, with the reason), `rejected_event`, `cluster_actor` (cluster actor →
row id), `delivery_ledger`, the checkpoint chunks (`rsh-workers/checkpoint/<name>`) and the
novelty baseline (`rsh-workers/novelty-baseline/<name>`: chunks `b<generation>.<n>` and a
`head` written under compare-and-set).

### Absorbed identifiers (aliases)

When the cluster stage merges actors or campaigns, the absorbed identifier stays in older
records, links, bookmarks and exports. For each identifier whose meaning changed, the stage
emits one `cluster_alias` record and the sink keeps the latest of each (`src/alias.rs`, `pub
mod alias`). Readers (rsh-api) read this shape from rsh-store's keyed documents:

- namespace `rsh-workers/alias/<actor|campaign>/<shard>`, `<shard>` the first two
  hexadecimal digits of SHA-256 of the absorbed identifier (`alias::alias_namespace`);
- key: the absorbed identifier;
- value: `{"format":"rsh-workers/alias/1","kind":"actor","from":"act_000002",
  "to":"act_000001","at":1798000000000,"seq":42}` (`at`: change time, Unix milliseconds;
  `seq`: the cluster engine's change number).

`"to": null` says the identifier is its own again (an actor revived, a campaign split out
again); it replaces the alias instead of deleting it, so that a replayed older change cannot
bring it back. A newer `(at, seq)` replaces an older one. A reader follows `to` until a
document is missing or says `null` (`alias::resolve_alias`: at most 32 hops, a loop stops
where it closes). Before a row of a batch is written the sink stores the batch's aliases, and
a late record that names an absorbed identifier is written under the one that took it in
(links that record the merge or split itself keep their names). An actor dissolved without a
successor gets no alias.

### Miss records

A miss is a request that a decoy's profile could not answer exactly. The workers make one from
each `rshoney.http` event that carries `rshoney.response.miss` (`src/misses.rs`), and write it
with `rsh_store::state::misses` into the records `rsh-api` serves as "misses".

- **What is a miss.** Only what the farm calls one: answered by the nearest class rule
  (`degraded`), by a twin (`twin`), or by nothing (`none`). Events without the member, requests
  never answered, connection-policy answers and killed decoys are not. SSH, MySQL and
  PostgreSQL events are not read. Requests that follow on a session already on a twin carry no
  `miss` member.
- **One record per profile version and shape.** Shape: method; HTTP version; path; query
  parameter names (not values), sorted, without repeats; the reason with its rule, route or
  handler; the near routes. In a path segment, digits become `{n}`, UUIDs `{uuid}`, long
  hexadecimal names `{hex}`, mixed letter and digit names `{token}`, `;parameters` `;{m}`,
  over 64 characters `{long}`, and after 16 segments `{more}`. Percent-escapes are written in
  lower case. Case is kept.
- **Once per event.** Each counted event writes a mark in the same transaction, so redelivery
  and two worker processes count it once. Marks are kept `seen_retention_days` (3). A message
  comes again within minutes (`ack_wait` times `max_deliveries`: 10 minutes at 30 s and 20);
  the rest is for workers stopped over a weekend with counted messages not yet acknowledged.
  After a longer stop at most `max_ack_pending` (1 000) of them count twice.
  `rsh-workers replay` counts no miss, since it could not know what was counted.
- **Content.** Count, first and last seen (in `miss_tally`, so that counting never changes the
  revision an analyst writes against), the first 32 decoys and the latest 32 sessions, and one
  example request. The example has a `request_sha256` only when the stored bytes are complete
  and are the ones received (not HTTP/2, not cut). An example with the `credential` mark keeps
  it and says so (`request.access`). The API decides who sees the bytes. An example older than
  `example_retention_days` (30, the captures' period: set it to that period if you change it)
  gives way to the next one, so that a replay is not offered for bytes that are gone. A miss
  that is not seen again keeps its example, bytes or not.
- **No secrets.** The record holds the target and one request line made of it, nothing else of
  the request. In both, masked as `[redacted]`: every query value, whatever its name (split at
  `&` and `;`); all of a part that does not read as `name=value` (a bare string, JSON, `%3D`
  in place of `=`, Base64 with its padding, a name that looks like a token or a number);
  `user:password@` in front of a host; the values of a path segment that holds `=` or `;`
  (matrix parameters), and all of a segment that holds them percent-encoded. Parameter names
  are kept (64 characters at most). **A path can hold a secret** that is not written as a
  parameter (`/reset/<token>`): it stays as sent. So may a name, when an attacker sends a
  secret as one (`?secret=` with nothing after it). The whole request is in the object store:
  that is where one reads it. Control and direction characters are written out. The events in
  the event store are not changed by this.
- **A closed miss seen again** is counted and stays closed. Closing is a person's decision. A
  later profile version has its own records. The `left_out_…` records are the exception: one
  that counts again is opened again.
- **Limits** (`store.sinks.mapping.misses.limits`): `max_open_per_profile` 500,
  `max_new_per_source_per_hour` 30, `max_records` 20 000. What is over a limit is counted in
  one record per profile version and limit (reason `left_out_…_limit`, no request bytes) and in
  the metrics, also per product (`rsh_workers_store_misses_left_out_total{product,limit}`,
  `limit` `profile`, `source` or `records`; 256 products named, the rest under `other`). These
  count sightings, not distinct shapes, since a shape left out is not remembered. It never
  stops the pipeline. `store.sinks.mapping.misses.enabled: false` stops
  the writing.
- **A source** is an IPv4 address (an IPv4-mapped one counts as it), or an IPv6 /64.
- **One IPv4 address can still fill a version's queue**, in about 17 hours at the defaults
  (500 open misses, 30 new ones an hour). The operator then sees one row per profile version,
  reason `left_out_profile_limit`, whose count rises, and
  `rsh_workers_store_misses_left_out_profile_total`. New shapes of anyone get no row of their
  own until misses are closed (the open ones are counted again at most every 30 s).
- **Cost.** One write per batch of events (150 per transaction). A store error that can pass
  is retried by the sink. Any other is logged and counted in `misses_failed`.
- **Size.** A mark takes about 360 bytes in PostgreSQL with its indexes (measured on 20 000
  marks). At 100 misses a second: 3.1 GB written a day, 9 to 12.5 GB held (the marks of the
  last 3 to 4 days). Old marks are removed at checkpoints, at most every 10 minutes, in passes
  that go on until none is left. PostgreSQL reuses the space after a vacuum.
- **What stays.**
  - A record not seen for `store.sinks.mapping.misses.record_retention_days` (default: the
    events' retention, 365 days; 0 keeps them; at most 3650) is removed with its counters,
    open or closed, in the same pass as old marks (`rsh_workers_store_misses_purged_total`).
    `erase_source` does not touch them.
  - They hold personal data: session ids, and the path and parameter names of the example.
  - `max_records` counts closed records too.

Checkpoints (store and KV backends) are incremental: each stage-lane snapshot is cut into
content-defined chunks (gear rolling hash, at most `chunk_bytes`) stored once under their
SHA-256 (`k<digest>`); a manifest lists each blob's length, digest and chunks; the head
(`format: manifest/1`) names the manifest and is written last. A commit writes only the chunks
the previous checkpoint did not have and then deletes the chunks nothing references any more,
so an idle lane, or the unchanged part of a large one, is not written again. Every chunk, blob
and the manifest are verified on load. Checkpoints written whole by earlier versions are still
loaded.

The novelty baseline hand-over is exactly once across restarts: at each checkpoint barrier a
lane moves what it learnt into a numbered pending layer (still read for scoring, saved in the
lane snapshot), submits it to the job only once the checkpoint holding it is committed, and
drops it once the job reports it stored. The job merges deltas in order per contributor
(`<name>/lane-<i>.<epoch>`), skips sequence numbers it has already merged, and writes the
merged baseline with its per-contributor high-water marks in one compare-and-set.

Analyst verdicts on novelty candidates come the other way. rsh-api writes each verdict once,
in the `rsh_novelty::Verdict` JSON form, as a keyed document: namespace `novelty_verdicts`, key
the verdict id (`nvd_…`, equal to its `id` field). It never changes or deletes it. Every
novelty lane lists the namespace every `poll_interval_ms`. It reads the keys it has not
settled, at most `max_reads_per_poll` per poll, and keeps the verdicts whose candidate its
engine does not hold for `unknown_retry_secs`. It hands at most `max_applies_per_poll` to
`Engine::apply_verdict`, oldest analyst time first. The keys it settled (applied, already in
the engine, refused, malformed, not held) are saved in the lane snapshot next to the engine
state they changed. After a restart, a verdict applied after the checkpoint is applied again,
because its effect was lost with that state; the others are not read again. Above
`max_tracked` keys, the lowest leave the set and become a floor: every key at or below the
floor counts as settled. A verdict is taken back by a document in namespace `novelty_reverts`,
key the verdict id, value `{"verdict", "analyst", "at"}` (`src/stages/novelty/README.md`).

Read side: `StoreSinks::reader` (`DerivedReader`: `session(id)`, `records(kind, max)`,
`rows::<Entity>(max)`; typed, field-queryable reads `query::<Entity>(&RowQuery)` (filters,
sort, keyset paging in the store) and `aggregate::<Entity>(&RowFilter, &RowAggregate)`, and
the shortcuts `session_row(id)`, `credentials_of_session(id, max)`,
`enrichment_of_session(id, max)`, `quarantines_by_code(code, max)`), or rsh-store's own query
API on the same backends. The intake tables come with rsh-store migration 0004.

## Running it

```
rsh-workers --config workers.yaml            # run until SIGTERM / Ctrl-C, then drain
rsh-workers --config workers.yaml --check    # validate config and files, probe bus and store
rsh-workers --config workers.yaml --check --offline   # the same without contacting anything
rsh-workers --config workers.yaml --dev      # allow in-memory outputs (development only)
rsh-workers --config workers.yaml replay --jsonl events.jsonl --from 2026-12-01T00:00:00Z \
    --to 2026-12-02T00:00:00Z --stages ingest,normalise,sessionise --derived-out derived.jsonl
rsh-workers replay --stream EVENTS --from 2026-12-01T00:00:00Z --to … # from the bus: ephemeral
                                             # consumer starting at --from, ends at --to
rsh-workers replay --stream EVENTS --consumer replay-1 …   # through a dedicated durable consumer
```

`run` refuses to start when an output would not survive the process (memory or no event or
derived sink, memory checkpoints, rsh-store's in-memory doubles, the in-process bus) unless
`development: true`, `--dev` or `RSH_WORKERS_DEV=1`. On SIGTERM it stops reading, drains the
lanes, writes a final checkpoint (stages get `on_checkpoint_committed` for it) and acknowledges
what it covers. Nothing enters the lanes after the final barrier, not even a tick: the commit
task stops once that checkpoint is committed, so a later tick's output could not be written
(a failed final checkpoint lets ticks resume until it is retried). `--check` validates the configuration, the stage plan and every file the
stages name, prints the store connection with secrets as `[redacted]` and the overrides
applied (names, never values), then asks the bus and each store backend for its health
(read-only: no provisioning, migration or write; the schema must be current). It exits
non-zero if anything fails.

Replay keys outputs as the live run does, so replaying into the same sinks writes nothing
twice. It keeps checkpoints in memory and turns ticks off (lane clocks follow the replayed
events). `--fresh-keys` re-derives keys instead of trusting the `pipeline.key` of
stored events. A replay counts no miss: see "Miss records".

### Configuration

YAML (or JSON) file, `--config` or `RSH_WORKERS_CONFIG`; every section is optional.

```yaml
bus:
  kind: nats                          # memory (default) | nats
  nats: { servers: ["nats://127.0.0.1:4222"] }
  provision: false                    # create the topology at start (privileged)
source:
  consumers: [{ stream: EVENTS, name: ingest }]
pipeline:                             # PipelineConfig; defaults shown
  lanes: 4
  queue_capacity: 64
  in_flight_max: 1024                  # lowered below every consumer's max_ack_pending
  in_flight_bytes_max: 67108864
  checkpoint_interval_ms: 1000
  tick_interval_ms: 1000
  redelivery_wait_ms: 30000           # after a restart; see "Assumed" (lane clocks)
state: { kind: store, name: workers, chunk_bytes: 524288 }  # store | kv | file | memory
sinks:
  events:  { kind: store }                    # store | jsonl | memory | none
  derived: { kind: store }
  publish: { kind: bus, prefix: rsh.derived } # none | memory | bus
store:
  kind: remote                                # remote (default) | memory (development)
  connection:                                 # rsh-store's StoreConfig (RSH_* override it)
    clickhouse: { url: "http://127.0.0.1:8123", database: rsh, user: rsh }
    postgres:   { url: "postgres://rsh@127.0.0.1:5432/rsh" }
    s3:         { endpoint: "http://127.0.0.1:9000", region: us-east-1 }
  sinks:
    ingest: { queue_capacity: 10000, max_batch_rows: 10000, linger_ms: 100 }  # rsh-store IngestConfig
    max_pending_events: 20000                 # unconfirmed inserts before `write` waits
    doc_shards: 256
    mapping: { actor: "system:rsh-workers", observed_feed: rsh-workers-observed,
               actor_confidence: 0.5, projections: true, concurrency: 16 }
    retention: { default_days: 400, per_kind: { credential: 90 } }
  objects: true                               # the malware stage reads samples from S3
  delivery_ledger: true                       # the publish stage's ledger in rsh-store
  novelty_baseline: { enabled: false, name: workers, interval_ms: 300000,
                      chunk_bytes: 1048576, max_queued: 4096 }  # + limits (rsh-novelty BaselineLimits)
development: false
ops: { listen: "127.0.0.1:9102" }     # non-loopback needs allow_non_loopback: true
log: { format: json, level: info }
selection: { disabled: [novelty] }    # or only: [...]
stages:
  ingest:      { max_event_bytes: 1048576, schema_versions: ["1"], clock_future_secs: 300 }
  normalise:   { max_depth: 4, max_value_bytes: 16384 }
  enrich:
    enricher: { ... }                 # rsh-enrich EnrichConfig (datasets, scanner lists)
    full: { enabled: true, deadline_ms: 3000, max_pending: 256, system_resolver: false }
    scanner_user_agents: []           # [{ name, contains }] — a claim, not a classification
    honeytokens: { keyring_file: ..., kinds_file: ..., placements_file: ... }
  credentials:
    keys_file: /etc/rsh/credintel-keys.yaml   # encryption keys and peppers (hex)
    allow_ephemeral_keys: false               # true only in development
    directory_file: ...
    honey_file: ...
    defaults_file: ...
  sessionise:  { inactivity_secs: 900, connection_grace_secs: 60, max_duration_secs: 86400,
                 update_interval_ms: 5000 }
  visits:      { gap_secs: 1800, max_open_per_source: 4 }
  novelty:
    deltas: { interval_ms: 300000, max_pending: 4 }  # lane hand-over cadence
    verdicts:                         # analysts' verdicts from rsh-api (needs the store)
      enabled: true
      namespace: novelty_verdicts
      poll_interval_ms: 10000         # per lane
      max_keys_per_poll: 100000       # rsh-store's default cap on a namespace
      max_reads_per_poll: 256
      max_applies_per_poll: 64        # batch handed to the engine per poll
      max_doc_bytes: 65536            # larger documents are skipped as malformed
      max_held: 4096                  # read, not applied yet (candidate not held here yet)
      unknown_retry_secs: 3600        # then settled as not held
      max_tracked: 100000             # settled keys kept in the lane snapshot
      store_timeout_ms: 500           # per store call
      poll_budget_ms: 1000            # per poll (at most 1500: the tick's deadline is 2 s)
```

Environment overrides (deploy/dev/README.md): `RSH_NATS_URL` (sets `bus.kind: nats`),
`RSH_NATS_USER` + `RSH_NATS_PASSWORD` (kept as a reference to the variable, never copied) or
`RSH_NATS_PASSWORD_FILE`, `RSH_WORKERS_OPS_LISTEN`, `RSH_WORKERS_LANES`, `RSH_WORKERS_DEV`;
rsh-store's `RSH_CLICKHOUSE_URL`, `RSH_CLICKHOUSE_DATABASE`, `RSH_CLICKHOUSE_USER`,
`RSH_CLICKHOUSE_PASSWORD`, `RSH_DATABASE_URL`, `RSH_S3_ENDPOINT`, `RSH_S3_REGION`,
`RSH_S3_ACCESS_KEY_ID`, `RSH_S3_SECRET_ACCESS_KEY`. Every secret may instead come from a file
named by `<NAME>_FILE` (at most 64 KiB, trimmed; errors name the file, never its content).
Secrets print as `[redacted]` in `--check`, logs and `Debug`. `--check` lists the overrides
applied. The schema, migrations and bucket are created by `just dev-migrate` (rsh-store), not
by the workers.

Nothing an attacker could fingerprint is set by this crate: it serves no decoy traffic. The
lists that classify traffic (scanner user agents, default credentials, directory, honey
credentials, honeytoken kinds) all come from configuration files; none is shipped.

### Operations endpoint

Loopback by default (`127.0.0.1:9102`): `/metrics` (Prometheus text: the pipeline, the stages,
the bus client, the store sinks: `rsh_workers_store_{events_written,events_resubmitted,
events_rejected,ingest_inserts,ingest_retries,docs_written,docs_unchanged,rows_written,
rows_unchanged,rows_skipped,rows_refused}_total`, and
`rsh_workers_store_misses_{counted,created,duplicate,left_out_profile,left_out_source,
left_out_records,failed,purged}_total`, `rsh_workers_store_misses_left_out_total`,
`rsh_workers_store_events_replays_skipped_total`,
`rsh_workers_store_events_replay_lookups_failed_total`), `/healthz` (live: no pipeline task failed), `/readyz` (running, not draining, no sink
failing),
`/status` (JSON summary). Indicators of docs/06 §10: per-stage throughput
(`rsh_workers_stage_items_total`), latency histograms (`rsh_workers_stage_latency_seconds`,
`rsh_workers_end_to_end_seconds`), queue depth (`rsh_workers_queue_depth`), lag behind the bus
(`rsh_workers_bus_lag_seconds`), quarantine and dead-letter counts
(`rsh_workers_quarantined_total{stage,code}`, `rsh_workers_dead_lettered_total`), late events
(`rsh_workers_late_events_total`), enrichment health (`rsh_workers_enrich_provider_up`,
`rsh_workers_enrich_full_total{outcome}`), sink health (`rsh_workers_sink_failing`,
`rsh_workers_sink_pending`, `rsh_workers_sink_latency_seconds`), per-producer rates and gaps.
Logs are structured (`tracing`) and never carry secrets, payloads or record contents. The
bus client (`async_nats`) logs every received frame with its payload at `trace`, so the
binary caps that target at `info` whatever the level or `RUST_LOG` say
(`cli::CAPPED_LOG_TARGETS`).

## Public API sketch

```rust
// Building and running a pipeline
let pipeline = PipelineBuilder::new(env)
    .registry(Registry::builtin())            // or .with(my_stage::registration())
    .selection(StageSelection::default())
    .stage_configs(cfg.stages)
    .services(Services::new().with(object_store))
    .sinks(Sinks { events, derived, publisher })
    .state(Arc::new(KvStateBackend::new(kv_bucket, "workers", 512 * 1024)?))
    .config(PipelineConfig::default())
    .start(Box::new(BusSource::new(consumers))).await?;
pipeline.health(); pipeline.status(); pipeline.checkpoint().await?; pipeline.wait().await?;

// Whole binary behaviour, as a library
app::run(cfg, env, Registry::builtin(), services, shutdown, drain_timeout).await?;
app::check(&cfg, env, registry, services, overrides)?;    // -> CheckReport { plan, overrides }
app::replay(cfg, env, registry, services, ReplayArgs { .. }).await?;  // -> ReplayReport

// Extension point (STAGES.md)
pub trait Stage: Send {
    async fn process(&mut self, item: &mut WorkItem, cx: &mut StageContext<'_>) -> Result<(), StageError>;
    async fn on_tick(&mut self, cx: &mut StageContext<'_>) -> Result<(), StageError>;
    fn snapshot(&self) -> Result<Option<Vec<u8>>, StageError>;
    fn restore(&mut self, snapshot: &[u8]) -> Result<(), StageError>;
    fn before_snapshot(&mut self, checkpoint: u64);              // default: nothing
    async fn on_checkpoint_committed(&mut self, checkpoint: u64); // once it is durable
}

// rsh-store (sinks::store)
let backends = StoreBackends::connect(&cfg.store.connection, env.clone())?; // or ::memory(env)
let sinks = StoreSinks::build(&backends, env, &StoreSinkSettings::default())?;
let pipeline_sinks = sinks.sinks();                 // Sinks { events, derived, publisher: None }
sinks.reader.records(DocKind::Session, 1000).await?; sinks.reader.rows::<Alert>(1000).await?;
StoreStateBackend::new(backends.docs.clone(), "workers", 512 * 1024)?;  // checkpoints
StoreDeliveryLedger::spawn(sinks.docs.clone(), 4096);                    // publish ledger

// Novelty shared baseline (stages::novelty); app::run does this when enabled
let job = BaselineJob::open(backends.docs.clone(), &settings, state_limits, env).await?;
services.insert(job.sink());                        // Arc<dyn DeltaSink>: the lanes hand over
let task = job.clone().spawn(cancel.clone());       // merges every interval_ms
job.flush().await?;                                 // -> FlushReport { merged, duplicates, .. }
// Analysts' verdicts for the novelty lanes; app::store_services inserts it with the store
services.insert(NoveltyVerdictStore(backends.docs.clone()));  // Arc<dyn CasActorStateStore>
// config: stages.novelty.verdicts = VerdictFeedConfig (namespace VERDICTS_NAMESPACE)
app::check_reachability(&cfg, env).await;           // -> Vec<Reach { what, ok, detail }>

// Outputs
pub trait EventStore    { async fn write(&self, batch: &[StoredEvent]) -> Result<(), SinkError>; async fn flush(&self) -> …; fn policy(&self) -> SinkPolicy; }
pub trait DerivedStore  { async fn write(&self, batch: &[Derived]) -> Result<(), SinkError>; … }
pub trait DerivedPublisher { async fn publish(&self, batch: &[Derived]) -> Result<(), SinkError>; … }
pub trait StateBackend  { async fn commit(&self, cp: &Checkpoint) -> Result<(), StateError>; async fn load_latest(&self) -> …; }
// Implementations: StoreEventSink, StoreDerivedSink (rsh-store), Memory{Event,Derived}Store,
// Jsonl{Event,Derived}Store, MemoryPublisher, BusDerivedPublisher; StoreStateBackend,
// MemoryStateBackend, KvStateBackend, FileStateBackend.

// Credential material sources (stages::credentials::sources)
pub trait DirectorySource { fn snapshot(&self) -> Result<Option<DirectorySnapshot>, String>; … }
pub trait HoneySource     { fn credentials(&self) -> Result<Vec<HoneyCredentialSpec>, String>; … }
pub trait DefaultsSource  { fn list(&self) -> Result<DefaultCredentialList, String>; … }
// File* and Memory* implementations; keys through rsh_credintel::KeyProvider.

// In-process test harness (harness module)
let mut h = Harness::builder().stage_config("visits", json!({"gap_secs": 60})).start().await?;
h.send_event(&event, "farm-1").await?; h.settle().await?; h.tick().await?;
h.stored_events(); h.derived(); h.published(); h.settlements();
```

Each stored event carries `rshoney.extra.pipeline`: idempotency key, raw length, producer and
sequence, clock skew, flags, skipped stages, canonical forms, source context, fingerprints,
session and visit ids.

## Tests

`cargo test` (in this directory) runs the unit tests and one integration-test binary,
`tests/it/main.rs`, whose modules are the former test files (`cargo test --test it
<module>::` runs one): `e2e` (every rsh-core sample dataset through the harness; the
end-to-end run below), `store_sinks` (the rsh-store sinks on the doubles: every event once,
restart, store outage, alert rows following the engine, actors and campaigns, trips,
indicators and objects, hostile records through the mapping (proptest), throughput),
`functional` (credentials and secret search over every output, log and metric; honeytoken
trips; a quarantine reason per malformed class; a stage added through the registry and a
contained panic; the checkpoint-committed hook; throughput floor; replay idempotence),
`resilience` (random kills and restarts compared with an uninterrupted run; snapshots; a
stalled sink stops consumption with bounded memory), `sessions`, `session_clock` (farms cut
off for an hour and for two days beside a live one, a stopped worker's backlog, a crash with
unacknowledged messages, forgotten sessions, identical replay, a snapshot without arrival
times, an idle answer from before a pause), `two_farms`, `tick_floor` (each condition under
which a tick may take the present for its floor), `crash_sim` (seeded kills, stops and
checkpoint failures, visits and alerts checked afterwards; `RSH_CRASH_SIM_SEED=7` or
`=100..200` tries other seeds), `store_rows`, `props`, `jetstream` (a real
NATS JetStream in Docker), and one module per analysis stage (`stage_attribute`,
`stage_novelty`, `stage_cluster`, `stage_malware`, `stage_alert`, `stage_publish`). Log
capture is one process-wide subscriber (`support::logs()`, debug and above;
`RSH_WORKERS_TEST_LOG=trace` widens it) with the binary's filter.

Unit tests beside the code (`cargo test --lib`) cover, among others, the cluster operation
queue, alert state persistence, the list fetcher, the feature trackers, signed packages and
the orphan sweep.

**End to end** (`e2e::bus_to_store_on_the_doubles`, always; `e2e::bus_to_store_on_real_backends`
when the dev stack's pinned ClickHouse, PostgreSQL and RustFS images are present locally):
a stream through the bus client (JetStream in Docker when the `nats:2.12-alpine` image is
present, the in-process bus otherwise) into rsh-store through the binary's own assembly
(`app::build_store`, `store_services`, `build_state`, `build_sinks`), read back through
rsh-store's query API. The stream has a sample of every dataset, four sessions from three
sources on two decoys, a brute force, a honeytoken presented as a password, a file whose
synthetic sample is in the object store, an out-of-order event, the same bytes again under a
new bus id and under the same bus id, a malformed message, and a kill of the first process
after its sinks wrote and before its checkpoint. Checked: every input event stored exactly
once and schema-valid, no event id twice; the constructed sessions closed with their source,
first and last times and counts (nothing counted twice after the restart); one honeytoken
alert row and one `opened` record; the token tripped once; the sample analysed once, its
object row flagged, the host it mentions an indicator; the malformed message dead-lettered;
and none of the brute-force passwords, the sample password or the honeytoken value in the
events, documents, rows, checkpoint chunks, logs, metrics, dead-letter detail, nor (real run)
in `pg_dump` and every ClickHouse table. The real run also checks `--check`'s reachability
against the live backends. Containers are named `rsh-workers-test-*`, capped in memory
(ClickHouse 768 MiB, PostgreSQL 256 MiB, RustFS 384 MiB, NATS 256 MiB), removed afterwards,
and one stack runs at a time (`support::docker::stack_lock`). Images are never pulled.

## Verified and assumed

Miss records (2026-12-23, macOS arm64): made from events an `rsh-farm` test farm published
with the illustrative profile (HTTP/1.x, HTTP/2, a twin hand-off), on the in-memory double.
Not tried with real traffic: the shape rules and the three limits are choices, not
measurements.

Verified by tests in this crate (last full run 2026-12-24, Linux x86_64):

- the guarantees above, against the in-memory bus and against a real JetStream 2.12 server
  (provisioning, consumption, dead-letter payload and detail, KV-backed checkpoints, published
  derived subjects, restart without redelivery);
- the end-to-end run against the store doubles, and against ClickHouse 26.8, PostgreSQL 18.7,
  RustFS 1.0.7 and NATS 2.12 containers, every check passing, the final secret scan included;
- independence from the calendar: fixtures are pinned to 2026-12-14, the in-process bus runs
  on a `harness::ScenarioClock`, runs over a real server (which stamps the real time) set
  ingest's clock bounds and the stores' retention wide, and one end-to-end scenario runs with
  a bus clock a year ahead. Events held back for more than `ingest.clock_past_secs` are
  flagged, count from their ingest time, and their sessions still close;
- with a test each that could fail: the cluster operation queue (cursor, restart, write-back
  failures), alert state persistence (warm reload, refused writes) and digests, the
  attribution feature trackers across a restart, the list fetcher against a local TLS server
  (HTTPS only, no redirect, size and time limits), delivery state on disk across a crash,
  signed packages, the orphan sweep and the novelty verdict feed. Except for the delivery
  state and the list fetcher these use rsh-store's in-memory doubles; the same store calls
  (revisions, key paging) are checked against PostgreSQL by rsh-store's own suite;
- on the doubles: the exposure correlation through the alert stage with the shipped rule pack
  (run, run and exposed, not run, unknown), aliases followed by a late record, the miss
  retention, verdict reverts, and a checkpoint written by the version before (stages
  credentials, novelty, cluster and alert) loaded and carried on. The exposure documents are
  written by the tests in the shape rsh-api's source gives them, not by a running rsh-api;
- against a real ClickHouse 26.8: replayed events that are already stored are left out, so the
  hourly roll-up counts each once
  (`store_sinks::a_replayed_event_is_not_counted_again_on_clickhouse`).

Assumed, not verified against a production system:
- The farm sets `event.sequence` per producer and the `Rsh-Producer-Id` header; without
  them gaps are not detected and the producer falls back to `unknown`.
- Response-source mapping for the session summary: `replica` + `degraded` fidelity → class,
  `replica` → exact, `degraded` → degraded, `twin`/`dressed_twin` → twin, `synthetic` →
  synthetic.
- Events without an id are stored with the pipeline's idempotency key as `event.id`; two
  different events that claim the same id and timestamp collapse into one row in rsh-store.
- Indicators the pipeline observes go to one feed, `rsh-workers-observed`, created disabled
  at TLP red: publishing is the publish stage's decision, not the store's.
- A `campaign_split`, and a `campaign_ended` for a campaign merged into another, carry what each
  campaign concerned holds (`campaigns` in the finding's detail); the sink replaces the row's
  status, dates and themes and the membership links with it. A campaign that was merged into
  another is named with `merged_into`: its membership links are removed and its row keeps its
  dates and themes, `dormant`. A descriptor that names any `campaign_*` finding gets
  `campaign_split` (at `informational` unless it says otherwise). Actor links to a campaign
  absorbed before this was done stay until the campaign is split again.
- Actors created from cluster changes get confidence 0.5; `campaign_ended` sets a campaign
  `dormant` (an analyst closes it); an alert row's id derives from the alert id and its first
  firing time.
- Lane clocks of sessionise, visits and cluster advance with bus time (`event.ingested`,
  stamped where the message enters the bus), that of alert with event time. Producers are
  served in turn, so bus time is the oldest stamp still waiting for admission or deferred,
  else the newest one fetched. A tick raises the clocks to the *tick floor* less
  `tick_lag_secs`: the wall clock while the last fetch found nothing and nothing waits for
  admission, else that bus time. A session or
  visit therefore ends when bus time passes its last arrival plus `inactivity_secs`, however
  old its events are; `max_duration_secs` and the summaries use event time. After a restart
  from a checkpoint the source is not trusted as idle for `pipeline.redelivery_wait_ms`
  (30 s, raised to the longest `ack_wait` of the configured consumers), while unacknowledged
  messages come back. An idle answer is believed for twice the fetch wait plus 5 s after it was
  asked for, so that the first tick after a pause of the process does not take the present for
  its floor. Live-feed updates are flushed on ticks with the wall clock.
- The workers' clock and the bus server's agree to well within `inactivity_secs`: the tick
  floor of an idle source is the workers' clock, the arrivals it is compared with are the
  server's.
- The system DNS resolver is used for the full enrichment path only when configured
  (`full.system_resolver: true`); otherwise the full path runs only with configured providers.

## Known gaps

- The end-to-end test `bus_to_store_on_the_doubles` (its real-backend twin shares the code)
  fails now and then: it moves the test clock on as soon as nothing is in flight, so a session
  can close before the bus has redelivered everything, and the update for the late event is
  then held back by `update_interval_ms`. The event is counted, not lost.
- Miss records: the shape rules are fixed. A value an attacker varies in a way they do not
  know (words, for example) makes new shapes, up to the limits; past `max_records` new shapes
  are only counted as left out until old records are removed. Marks of events older than the
  retention by more than 30 days (a backfill) are not purged.
- The console's records are polled: a change applies within `poll_interval_ms`. Suppressions
  can filter only on rule, severity, source address, decoy, session and actor. A destination
  with no console route gets one publication per alert, as before.
- An instance that stops without saying so counts in the API's answers until its report
  expires (`report_ttl_secs`).
- Incremental checkpoints still serialise each lane's whole snapshot at every checkpoint
  (only the writes are incremental), and a stage whose encoding reorders its state (hash
  maps) changes more chunks than it changed data. Chunks left by a crash between the head
  write and the clean-up, or by a commit whose previous manifest could not be read, are
  removed by the orphan sweep (`state.{kv,store}.orphan_sweep`: every 100 commits by
  default, first commit after start included, listing bounded by `max_keys`, deletes by
  `max_deletes`, counters `rsh_workers_checkpoint_orphan_*`). A bus bucket whose `KvStore`
  cannot list keys by cursor (`keys_after`: `Unsupported`) is not swept. The sweep runs inside the commit, so a
  large namespace delays that commit by up to `list_timeout_ms` plus the deletes. The file
  backend writes whole checkpoints.
- The credentials stage checkpoints rsh-credintel's own snapshot (`format: credentials/2`).
  A snapshot of another rsh-credintel version starts empty (counter `restore_dropped`);
  checkpoints of the earlier format are replayed through the bounded ring
  (`replay_records`). Pepper `rotation` is checked against the key file's pepper ids at
  start only.
- **Several consumers or streams.** They are read in turn, one batch each, and the lane clock
  counts only what has been fetched and is waiting or deferred. Where one consumer is far
  behind another and what was fetched from it is already processed, the clock can pass what
  it still holds, which then finds its session or visit ended. The later events start a new
  epoch or update the closed summary (`late_events`).
- **A replay in another order.** What the crashed run stored and the replay does not write
  again stays: actor links; an actor's higher `cluster_revision` tag, until the engine passes
  it (an operation that expects that revision is refused as stale); a campaign's status from a
  later event time than any change the replay makes. Both rows keep the highest value on
  purpose, so that writing old records again, as `rsh-workers replay` does, changes nothing.
  Also findings and documents written once under an engine sequence number (cluster changes).
  And an alert row: when the replay brings another message first, the engine gives the alert
  another identifier, and the crashed run's row stays beside the new one.
  What the replay writes again, alerts and events, is repaired:
  - The alert records of a run that took up replayed messages are written with a `revision`
    (`Derived::revision`: when the run's alert stage started). Of two records that say as much
    (no fewer occurrences, no earlier last occurrence) the later run's title, summary,
    severity and reasons stand, whichever of its records comes to say as much (also after its
    first ones, which count fewer); within that run, the one written last. The document kind
    `alert_revision` remembers the latest run that wrote, so that an earlier run's records
    change no text.
  - An event marked as replayed is looked up in the event store first and not written again,
    so the roll-ups count it once. When the lookup fails the event is written
    (`..._replay_lookups_failed_total`) and counted twice until the day's roll-ups are rebuilt.
    `rsh-workers replay` marks nothing: replaying into the same event store counts the events
    again until a rebuild (rsh-store).
- A session that was closed and that the lane has since forgotten
  (`recent_closed_per_lane`) starts again as a new summary. It gets a higher version than
  the stored one and replaces it, so the store then shows the later life of the session only.
- Sessions, visits and cluster windows of a checkpoint written before arrival times were
  kept expire by their last event time, as they did.
- The cluster stage's analyst queue (`cluster_ops` documents) is read one page of
  `max_keys_per_poll` keys per poll (rsh-store's `keys_after`), so a long queue takes several
  polls; settled documents get a TTL (`settled_ttl_secs`, 30 days) and are remembered
  (bounded), and a full page is reported (`ops_listing_truncated`). Operations are applied at
  most once (outcomes held in the checkpoint, written back after it commits); the rsh-api
  side that writes the documents is not part of this crate.
- The alert stage writes its engine state to rsh-store after each committed checkpoint and
  reloads it in the background at start: the first item waits up to `warm_wait_ms`; state
  arriving later is merged (`state_reload_late`). A `ClearNamespace` write deletes at most
  64 000 keys. Writes taken but not yet written at a crash are in the checkpoint and
  requeued on restore.
- The attribution stage's feature trackers (`max_feature_trackers` per lane) are restored
  from the checkpoint with the configured cap applied.
- The enrichment list refresher and provider retry run from lane 0 only; their refresh state
  is in lane 0's checkpoint. Lists are fetched only from their configured `refresh.location`
  (HTTPS, no redirect, no proxy, `list_fetch.max_bytes`, `timeout_ms`).
- rsh-fingerprint's JA4+ kinds are not computed here (the `ja4plus` feature is off and no
  packet-trace, DHCP or NTP material is built); when they arrive in annotations they are
  carried by name (`rshoney.ssh.ja4ssh`, cluster evidence map, publishable `ja4ssh`, `ja4d`,
  `ja4n`). Session summaries keep only JA3, JA4, HASSH and JA4H.
- The novelty baseline job runs in every workers process that enables it, all writing the
  same baseline under compare-and-set (reloaded and merged on conflict); contributors are per
  lane and epoch, so a lane whose snapshot is lost starts a new contributor and the old one's
  high-water mark stays in the baseline. A delta the baseline refuses (limits) is counted and
  dropped. Replay never hands over.
- Novelty verdicts (`stages.novelty.verdicts`) have these limits:
  - **Listing.** The API never deletes a verdict, so every lane walks the namespace, one
    page of `max_keys_per_poll` keys per poll (`verdicts_listings_truncated` counts the full
    pages). With many documents a verdict is applied several polls after it is written.
    Lanes do not share the listing.
  - **Lanes.** Candidate ids come from the payload's content
    (`c1-<template>-<sketch>`), so lanes holding the same payload cluster share an id and
    different clusters do not: a verdict reaches the lanes that hold the cluster it was given
    on. Near-duplicate payloads seen in different lanes can get different ids and then count
    as separate candidates. A lane that only creates the candidate after
    `unknown_retry_secs` does not get the verdict. Candidates of an older checkpoint keep
    their `c1-<template>-<n>` ids, which two lanes may share for different clusters.
  - **Order.** Verdicts are applied in the order they are read, and each poll's batch is
    sorted by analyst time. A verdict delivered late (the API re-sends a failed delivery at
    the candidate's next triage) is applied after newer ones. A key at or below the
    `max_tracked` floor is never read.
  - **Rescoring.** Verdicts are applied on wall-clock ticks, so a lane restored from a
    checkpoint applies the later verdicts again at a different point among the replayed
    events. Its scores can then differ slightly from the first run. Replay turns ticks off
    and applies no verdicts.
  - **Write-back.** Nothing is written back to the API's documents; the counters are the only
    report. Reverts are read (below) but no API endpoint writes them yet.
  - **Notes.** The engine keeps each verdict's note in its log (`engine.priors.max_log`), so
    the note is part of the lane snapshot.
- PostgreSQL's keyed-document store counts a namespace's entries on every insert; 256 shards
  per kind keep each namespace small.
- Clear secrets are zeroised where this crate owns the buffer (the credential detail, the
  captured secret, scrub needles and intermediate copies, replaced header and line values,
  the key file text and parsed keys), but copies inside rsh-core `Event` strings made before
  intake, the shared `Bytes` of the raw payload and allocator reallocations cannot be wiped
  from here.
- Visit session and decoy counts are lower bounds once the tracking limits are reached.
- On a bus bucket every orphan sweep reads the whole bucket (the server has no listing
  cursor); where the next sweep goes on from is stored beside the checkpoint.
- An export whose batch is over `packages.max_file_bytes` is written as several signed parts;
  an item that is over it alone fails its whole batch, which is retried and then abandoned
  (recorded), and writes no file.
- Alert state the store refuses (a namespace at its entry limit) is counted
  (`state_writes_rejected`) and kept in the checkpoints only.
