# rsh-workers

The data pipeline between the decoys and the security team (docs/06). It consumes farm events
from the bus as untrusted input; validates, normalises and enriches them; protects credentials;
builds sessions and visits; runs the analysis stages; and writes to the event store, the
derived-records store and the live feed. Delivery is at least once from the bus and
effectively once in the outputs, in order per key, and everything is observable.

It is a library (`rsh_workers`) with a thin binary (`rsh-workers`). This crate joins finished
libraries: `rsh-base`, `rsh-core`, `rsh-bus`, `rsh-enrich`, `rsh-fingerprint`, `rsh-credintel`,
`rsh-honeytoken`. The analysis crates still being written (attribution, novelty, clustering,
alerting, malware, publishing) attach through the stage registry: see [STAGES.md](STAGES.md).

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
cluster → alert → malware → publish`.

| Stage | Partition | What it does |
|---|---|---|
| ingest | producer | Limits first, then parse, then validate with rsh-core; quarantine with a reason code; producer-sequence gaps, fills and reuse; duplicates; clock sanity (flags, never re-times); per-producer rates. |
| normalise | any | Canonical forms next to the raw values (annotations): percent and other decoding layers with a depth cap, path canonicalisation, header names and values, user-agent and command-line tokens, charset repair flags. Each form points back to its source field. |
| enrich | source | rsh-enrich fast path inline; full path in a bounded side lane with a deadline (late results become `EnrichmentUpdate` records attached to the session); source class and scanner claims; client fingerprints through rsh-fingerprint; honeytoken recognition in credentials, bounded text fields and the request body. |
| credentials | single | rsh-credintel intake for every credential event (keyed hash, seal, detectors, directory match, honey credentials). After it, the event carries only what the protected record exposes; copies of the secret elsewhere in the event, the raw bytes and the canonical forms are redacted. |
| attribute, novelty | any | Placeholders (pass-through). |
| sessionise | session | Session summaries from transactions; out-of-order, late and duplicate events; sessions across restarts; closes by inactivity, connection close, maximum duration and capacity, with a reason; rate-limited opened/updated/closed records on the live feed. |
| visits | source | Sessions of one source across decoys within a gap window. |
| cluster, alert, malware, publish | any | Placeholders (pass-through). |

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
  pending enrichment, producer sequences) through `StateBackend`: in memory, a bus KV bucket
  (chunked), or a file. The checkpoint records the lane count and hash seed; a start with a
  different layout is refused rather than routing restored state to the wrong keys.

## Running it

```
rsh-workers --config workers.yaml            # run until SIGTERM / Ctrl-C, then drain
rsh-workers --config workers.yaml --check    # validate config, load files, print the plan
rsh-workers --config workers.yaml replay --jsonl events.jsonl --from 2026-12-01T00:00:00Z \
    --to 2026-12-02T00:00:00Z --stages ingest,normalise,sessionise --derived-out derived.jsonl
rsh-workers replay --stream EVENTS --consumer replay-1 …   # from the bus (dedicated consumer)
```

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
state: { kind: kv, bucket: rsh-workers-state, namespace: workers }   # memory | kv | file
sinks:
  events:  { kind: jsonl, path: /var/lib/rsh-workers/events.jsonl }  # none | memory | jsonl
  derived: { kind: jsonl, path: /var/lib/rsh-workers/derived.jsonl }
  publish: { kind: bus, prefix: rsh.derived }                         # none | memory | bus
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
`RSH_NATS_USER` + `RSH_NATS_PASSWORD` (kept as a reference to the variable, never copied),
`RSH_WORKERS_OPS_LISTEN`, `RSH_WORKERS_LANES`. `--check` lists the overrides applied.

Nothing an attacker could fingerprint is set by this crate: it serves no decoy traffic. The
lists that classify traffic (scanner user agents, default credentials, directory, honey
credentials, honeytoken kinds) all come from configuration files; none is shipped.

### Operations endpoint

Loopback by default (`127.0.0.1:9102`): `/metrics` (Prometheus text: the pipeline, the stages,
the bus client), `/healthz` (live: no pipeline task failed), `/readyz` (running, not draining, no sink
failing),
`/status` (JSON summary). Indicators of docs/06 §10: per-stage throughput
(`rsh_workers_stage_items_total`), latency histograms (`rsh_workers_stage_latency_seconds`,
`rsh_workers_end_to_end_seconds`), queue depth (`rsh_workers_queue_depth`), lag behind the bus
(`rsh_workers_bus_lag_seconds`), quarantine and dead-letter counts
(`rsh_workers_quarantined_total{stage,code}`, `rsh_workers_dead_lettered_total`), late events
(`rsh_workers_late_events_total`), enrichment health (`rsh_workers_enrich_provider_up`,
`rsh_workers_enrich_full_total{outcome}`), sink health (`rsh_workers_sink_failing`,
`rsh_workers_sink_pending`, `rsh_workers_sink_latency_seconds`), per-producer rates and gaps.
Logs are structured (`tracing`) and never carry secrets, payloads or record contents.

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
}

// Outputs
pub trait EventStore    { async fn write(&self, batch: &[StoredEvent]) -> Result<(), SinkError>; async fn flush(&self) -> …; fn policy(&self) -> SinkPolicy; }
pub trait DerivedStore  { async fn write(&self, batch: &[Derived]) -> Result<(), SinkError>; … }
pub trait DerivedPublisher { async fn publish(&self, batch: &[Derived]) -> Result<(), SinkError>; … }
pub trait StateBackend  { async fn commit(&self, cp: &Checkpoint) -> Result<(), StateError>; async fn load_latest(&self) -> …; }
// Implementations: Memory{Event,Derived}Store, Jsonl{Event,Derived}Store, MemoryPublisher,
// BusDerivedPublisher; MemoryStateBackend, KvStateBackend, FileStateBackend.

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

`cargo test` (in this directory): unit tests plus `tests/e2e.rs` (every rsh-core sample
dataset end to end, every output valid against rsh-core's schema), `functional.rs`
(credentials and secret search over every output, log and metric; honeytoken trips in a
credential and in a request body; a quarantine reason per malformed class; a stage added
through the registry and a contained panic; disabling placeholders; throughput floor; replay
idempotence), `resilience.rs` (random kills and restarts compared with an uninterrupted run;
snapshot and restore of sessions and detector windows; a stalled sink stops consumption with
bounded memory), `sessions.rs` (inactivity, connection close, late, out-of-order, duplicate
events, visits across decoys, producer sequences, under `TestEnv`), `props.rs` (per-key order
under parallel lanes; arbitrary bytes as bus messages), `jetstream.rs` (a real NATS JetStream
in Docker, containers named `rsh-workers-test-*`, skipped without Docker; image overridable
with `RSH_WORKERS_NATS_IMAGE`).

## Verified and assumed

Verified by tests in this crate: the guarantees above, against the in-memory bus and against a
real JetStream 2.12 server (provisioning, consumption, dead-letter payload and detail,
KV-backed checkpoints, published derived subjects, restart without redelivery).

Assumed, not verified against a production system:
- The farm sets `event.sequence` per producer and the `Rsh-Producer-Id` header; without
  them gaps are not detected and the producer falls back to `unknown`.
- Response-source mapping for the session summary: `replica` + `degraded` fidelity → class,
  `replica` → exact, `degraded` → degraded, `twin`/`dressed_twin` → twin, `synthetic` →
  synthetic.
- Lane clocks advance with event time; ticks use `max(lane clock, now − tick_lag)` so a quiet
  lane still closes sessions; live-feed updates are flushed on ticks with the wall clock.
- The system DNS resolver is used for the full enrichment path only when configured
  (`full.system_resolver: true`); otherwise the full path runs only with configured providers.

## Known gaps

- Snapshots are full, not incremental: a lane with tens of thousands of open sessions writes
  them all at every checkpoint (chunked in the KV backend). Fine at the documented scale; an
  incremental format is the next step if checkpoints grow.
- rsh-credintel's store aggregates (per-secret counters) are rebuilt on restore by replaying a
  bounded ring of recent records (`replay_records`), not checkpointed exactly; record and
  finding ids are made deterministic through the item environment.
- Clear secrets live briefly in rsh-core `String`s during intake and are not zeroised there.
- Bus replay selects by publish time through a dedicated consumer that reads the stream from
  the start; a start-time consumer in rsh-bus would avoid the scan.
- Visit session and decoy counts are lower bounds once the tracking limits are reached.
- The placeholder stages pass items through; their owners attach them (STAGES.md).
