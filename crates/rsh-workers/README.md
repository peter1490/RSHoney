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
| novelty | source | rsh-novelty: scores against a baseline shared through `Services` (`rshoney.novelty`); candidate findings. |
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

## Storage (rsh-store)

`sinks.events: { kind: store }` and `sinks.derived: { kind: store }` write through
`src/sinks/store/`:

- **Events** go through rsh-store's batching `Ingester` (bounded queue, back-pressure, retries).
  rsh-store deduplicates on `(timestamp, event.id)`; an event without an id is stored with the
  pipeline's idempotency key as `event.id`. A write the store refuses for good (an invalid row)
  becomes a `rejected_event` document holding the reason and the already-protected event.
- **Derived records** are written as keyed documents (the generic form below) and, where a
  typed rsh-store entity fits, projected onto it. Row ids are UUIDv7 derived from the record's
  idempotency key and time, so a replay writes the same rows; updates are read-merge-write with
  the row's revision (optimistic concurrency, 8 attempts). Analyst changes win: a status an
  analyst set, an assignee, a soft-deleted row are kept.

| `DerivedRecord` | Typed rsh-store entity | Generic form (document kind, mode) |
|---|---|---|
| `Session` | `sessions` row (id = the session id; `capture_sha256` = the recording manifest digest the close event names; a later version replaces an earlier one; the highest alert severity, the resolved actor and the capture are kept; without a resolved actor, the actor the cluster stage made the session a `member` of, the latest membership winning, also when the link is written after the row), and an `objects` row per valid file digest | `session`, versioned by `summary.version` |
| `Visit` | `visits` row (unique `visit_key`, versioned) | `visit`, versioned |
| `Finding` (cluster: actor and campaign changes) | `actors`, `actor_links`, `campaigns`, and a `findings` row | `finding`, once |
| `Finding` (malware `malware_analysis`) | `objects` (size, severity, `flagged`), and a `findings` row | `finding`, once |
| `Finding` (other stages) | `findings` row, once (detail capped at 16 KiB) | `finding`, once |
| `TokenTrip` | `honeytoken_trips` row; the token `planted → tripped`. The token is the one the trip names, else the single `honeytokens` row the API's keyring minter registered for the trip's kind and placement (`placement = "minter:<n>"`) | `token_trip`, once |
| `Alert` | `alerts`, one row per alert id (first/last seen, occurrences, status); `alert_details` with the same id (sessions, sources, actors, reasons, the decoy and its exposure class from the first session's row; the console's triage fields are never touched, only an engine close sets `closed`); the severity of up to 16 of its sessions is raised (`sessions` row, or a `session_severity` document the row reads when written later) | `alert`, once per record |
| `Indicator` | `published_indicators` in the feed `rsh-workers-observed` (disabled, TLP red) | `indicator`, once |
| `Publication` (delivered) | `published_indicators` in the destination's feed, when that feed is a known id | `publication`, once |
| `Link` | `source_links` row (unique `type|from|to`; strength and evidence follow) | `link`, once |
| `Credential` | none | `credential`, once (90 days) |
| `EnrichmentUpdate` | none | `enrichment_update`, once |
| `Quarantine` | none | `quarantine`, once |
| `Custom` | none | `custom`, once |
| `Event` | the event store | — |

The generic form is rsh-store's keyed-document table (`actor_state`): namespace
`rsh-workers/<kind>/<shard>` (256 shards), key the hex SHA-256 of the record's entity, value a
JSON envelope `{format: "rsh-workers/doc/1", kind, entity, key, version, record}` with the
tagged record (above 1 MiB, only its digest and length). Nothing in a record chooses a table,
a namespace, a bucket or a key: those come from the record kind and digests. Retention per
kind (`store.sinks.retention`): 400 days by default, credentials 90, delivery ledger 30,
checkpoints and cluster actor mappings kept. Other documents: `projection_failure` (a typed
row the store refused, with the reason), `rejected_event`, `cluster_actor` (cluster actor →
row id), `delivery_ledger`, and the checkpoint chunks (`rsh-workers/checkpoint/<name>`).

Read side: `StoreSinks::reader` (`DerivedReader`: `session(id)`, `records(kind, max)`,
`rows::<Entity>(max)`), or rsh-store's own query API on the same backends.

## Running it

```
rsh-workers --config workers.yaml            # run until SIGTERM / Ctrl-C, then drain
rsh-workers --config workers.yaml --check    # validate config and files, probe bus and store
rsh-workers --config workers.yaml --check --offline   # the same without contacting anything
rsh-workers --config workers.yaml --dev      # allow in-memory outputs (development only)
rsh-workers --config workers.yaml replay --jsonl events.jsonl --from 2026-12-01T00:00:00Z \
    --to 2026-12-02T00:00:00Z --stages ingest,normalise,sessionise --derived-out derived.jsonl
rsh-workers replay --stream EVENTS --consumer replay-1 …   # from the bus (dedicated consumer)
```

`run` refuses to start when an output would not survive the process (memory or no event or
derived sink, memory checkpoints, rsh-store's in-memory doubles, the in-process bus) unless
`development: true`, `--dev` or `RSH_WORKERS_DEV=1`. On SIGTERM it stops reading, drains the
lanes, writes a final checkpoint (stages get `on_checkpoint_committed` for it) and acknowledges
what it covers. `--check` validates the configuration, the stage plan and every file the
stages name, prints the store connection with secrets as `[redacted]` and the overrides
applied (names, never values), then asks the bus and each store backend for its health
(read-only: no provisioning, migration or write; the schema must be current). It exits
non-zero if anything fails.

Replay keys outputs as the live run does, so replaying into the same sinks writes nothing
twice. It keeps checkpoints in memory and turns ticks off (lane clocks follow the replayed
events). `--fresh-keys` re-derives keys instead of trusting the `pipeline.key` of
stored events.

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
  in_flight_max: 1024
  in_flight_bytes_max: 67108864
  checkpoint_interval_ms: 1000
  tick_interval_ms: 1000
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
  visits:      { gap_secs: 1800 }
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
rows_unchanged,rows_skipped,rows_refused}_total`), `/healthz` (live: no pipeline task failed), `/readyz` (running, not draining, no sink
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
stalled sink stops consumption with bounded memory), `sessions`, `props`, `jetstream` (a real
NATS JetStream in Docker), and one module per analysis stage (`stage_attribute`,
`stage_novelty`, `stage_cluster`, `stage_malware`, `stage_alert`, `stage_publish`). Log
capture is one process-wide subscriber (`support::logs()`, debug and above;
`RSH_WORKERS_TEST_LOG=trace` widens it) with the binary's filter.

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

Verified by tests in this crate: the guarantees above, against the in-memory bus and against a
real JetStream 2.12 server (provisioning, consumption, dead-letter payload and detail,
KV-backed checkpoints, published derived subjects, restart without redelivery); the store
sinks against rsh-store's in-memory doubles, and once against ClickHouse 26.8, PostgreSQL 18.7
and RustFS 1.0.7 of the dev stack (the end-to-end run, all checks passing except the final
secret scan, which found the bus client's trace-level frame log; the cap described under
"Operations endpoint" was added then, and the images were removed from this machine before
the run could be repeated).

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
- Actors created from cluster changes get confidence 0.5; `campaign_ended` sets a campaign
  `dormant` (an analyst closes it); an alert row's id derives from the alert id and its first
  firing time.
- Lane clocks advance with event time; ticks use `max(lane clock, now − tick_lag)` so a quiet
  lane still closes sessions; live-feed updates are flushed on ticks with the wall clock.
- The system DNS resolver is used for the full enrichment path only when configured
  (`full.system_resolver: true`); otherwise the full path runs only with configured providers.

## Known gaps

- Snapshots are full, not incremental: a lane with tens of thousands of open sessions writes
  them all at every checkpoint (chunked in the KV backend). Fine at the documented scale; an
  incremental format is the next step if checkpoints grow.
- rsh-credintel's store aggregates (per-secret counters) are rebuilt on restore by replaying a
  bounded ring of recent records (`replay_records`), not checkpointed exactly: rsh-credintel
  has no snapshot and restore of its aggregates. Record and finding ids are made
  deterministic through the item environment.
- Novelty's shared baseline is not yet written by a periodic job into rsh-store: rsh-novelty
  has no way to merge per-lane state into a baseline (no merge for its distinct counters and
  count-min sketches).
- Sessions, visits, findings, links, credential records, enrichment updates and quarantines
  have no typed rsh-store table: they live in the generic document form, readable through
  `DerivedReader` but not queryable by field.
- PostgreSQL's keyed-document store counts a namespace's entries on every insert; 256 shards
  per kind keep each namespace small.
- Clear secrets live briefly in rsh-core `String`s during intake and are not zeroised there.
- Bus replay selects by publish time through a dedicated consumer that reads the stream from
  the start; a start-time consumer in rsh-bus would avoid the scan.
- Visit session and decoy counts are lower bounds once the tracking limits are reached.
