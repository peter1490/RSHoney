# Writing a stage

How to add a stage to the rsh-workers pipeline. Every built-in stage is written this way,
including the six analysis stages (attribution, novelty, clustering, alerting, malware,
publishing). Read [README.md](README.md) first for the pipeline's shape and guarantees.

## 1. Where a stage lives

One directory per stage, `src/stages/<name>/`, whose `mod.rs` exposes:

```rust
pub const SPEC: StageSpec = StageSpec { name: "attribute", … };
pub fn registration() -> StageRegistration { … }
```

and two lines in the registry, `src/stages/mod.rs`:

```rust
pub mod attribute;
…
registry! { ingest, normalise, enrich, credentials, sessionise, visits, attribute, … }
```

The module is declared outside the macro so that `cargo fmt` reaches its files.

Nothing else changes. Registry order only breaks ties between stages that have no ordering
constraint between them. Outside this crate (tests, another binary), the same registration can
be added without touching the registry file:
`Registry::builtin().with(my_stage::registration())`.

Every stage is always compiled and registered: there are no build features and no
placeholders. A stage whose configuration section is absent must still start, change nothing
an existing test asserts, and say so once: the analysis stages then run as a pass-through and
log one `warn` each (`malware` keeps recording the digests an event names).

```sh
cargo test --test it stage_attribute::            # one stage's tests (module of tests/it)
cargo test                                         # unit tests and the whole suite
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The integration tests are one binary (`tests/it/main.rs`): add a file `tests/it/<name>.rs`
and a `mod <name>;` line there, never a new file directly under `tests/` (each would link a
100 MB executable). Fixtures stay in `tests/fixtures/<stage>/`.

The stage's library (`rsh-attrib`, `rsh-novelty`, `rsh-cluster`, `rsh-alert`, `rsh-malware`,
`rsh-publish`) is already a dependency of this crate; the stage directory is the adapter
between `WorkItem` and that library's own types. Keep the analysis logic in the library and
the adapter thin.

## 2. The declaration

```rust
pub const SPEC: StageSpec = StageSpec {
    name: "attribute",                       // [a-z0-9_-]{1,48}; config section and metrics label
    description: "vulnerability, stage, technique, tool, actor",
    needs: &[caps::EVENT, caps::NORMALISED], // capabilities an earlier stage must produce
    produces: &["attribution"],              // what later stages may `need`
    after: &["enrich", "credentials"],       // ordering, when those stages are enabled
    before: &["sessionise"],
    partition: Partition::Session,           // how items reach your lanes (§5)
    budget: Duration::from_millis(500),      // one `process` call; overrun = retryable failure
    on_failure: FailurePolicy::SKIP,         // or QUARANTINE, or your own
    sees_carriers: false,                    // also called for carriers (§4)
    placeholder: false,                      // true only for a pass-through registration
};
```

Capabilities produced by the built-in stages (`item::caps`): `event`, `ingest`, `normalised`,
`source_context`, `fingerprints`, `token_trips`, `credential_protected`, `session`, `visit`.
`plan()` fails at start (and in `--check`) if a need is not produced earlier, if the
constraints form a cycle, or if a selection names an unknown stage.

Failure policy: `StageError::Retryable` and budget overruns are retried `retries` times with
`backoff`; then, or at once for `StageError::Failed`, `then` applies. `Skip` continues without
your contribution and records it (`annotations.skipped`, flag `stage_skipped`). `Quarantine`
stops the item: later stages skip it, it is dead-lettered on the bus with
`stage=<name> reason=<code>`, and nothing of it is stored. `StageError::Quarantine { code,
detail }` quarantines whatever the policy. A panic inside `process` is contained: the item is
dead-lettered with reason `stage_panicked` and the lane continues with the same instance, so a
panic can leave your state half-updated: change state only after the parts that can fail.
Panic messages reach logs and dead-letter details (sanitised, 400 bytes): never format event
content or secrets into them. Use `Skip` for enrichment-like stages, `Quarantine` only when
continuing would store something wrong.

## 3. The work item

```rust
pub struct WorkItem {
    pub seq: u64,                    // input order
    pub kind: ItemKind,              // Event | Carrier
    pub origin: Option<Origin>,      // subject, stream, sequence, delivery count, headers
    pub raw: RawPayload,             // the bytes as received (sha256 kept even if redacted)
    pub event: Option<Event>,        // parsed and validated by ingest (rsh_core::Event)
    pub key: String,                 // idempotency key of the item (`evt:<id>:<sha16>`)
    pub disposition: Disposition,    // Active | Quarantined(..) | Duplicate { of }
    pub hints: PartitionHints,       // producer, source, session, decoy
    pub annotations: Annotations,    // everything earlier stages computed (below)
    pub derived: Vec<Derived>,       // records to write besides the event
    pub replayed: bool,              // an earlier run may have processed this message
    …
}
```

You are called only for active items (`is_active_event()`; carriers too if `sees_carriers`).
The event is attacker-derived: bounded loops, no unchecked indexing or arithmetic, no panics.

**Annotations** (`item.annotations`), filled by the built-in stages:

| Field | By | Content |
|---|---|---|
| `flags` | any | `Flag { code, stage, detail }`, at most 64; `flag()`, `has_flag()`. Codes so far include `clock_future`, `clock_past`, `producer_gap`, `producer_sequence_reused`, `out_of_order_arrival`, `stage_skipped`, `secret_copies_redacted`, `credential_intake_failed` |
| `ingest` | ingest | producer, producer sequence, size, parse warnings, clock skew |
| `normalised` | normalise | `NormalisedForms`: canonical fields (`field("url.path")`), headers (`header("user-agent")`), user-agent tokens, command-line argv; each with its decoding layers, flags and a `FieldRef` to the raw field |
| `source` | enrich | `SourceAnnotation`: rsh-enrich `SourceContext`, source class, scanner claim, collapsed flag |
| `fingerprints` | enrich | rsh-fingerprint results from the event's material |
| `token_trips` | enrich | `TokenTripRecord`s (also on `item.derived`) |
| `credential` | credentials | `CredentialAnnotation`: record id, keyed hash, finding ids, honey use, directory class — never the secret |
| `session` | sessionise | session id, position, late, out of order, opened |
| `visit` | visits | visit id |
| `skipped` | pipeline | stages that failed and were skipped |
| `ext` | any | `Extensions`: typed slots for your own data, `ext.insert(MyThing)`, `ext.get::<MyThing>()` |

Annotations are not written as such: the committer writes a selected view into the stored
event under `rshoney.extra.pipeline` (key, flags, skipped stages, canonical forms, source,
fingerprints, token trips, credential, session, visit id). `ext` is never written; it is the
place for data handed between stages of one item. If later stages or the console need your
result, write it into the event's own fields (`rshoney.attribution`, `rshoney.novelty`,
`rshoney.actor`) or emit a record.

**Writing into the event.** Allowed and expected for fields the schema gives you (attribution,
novelty, actor). Keep the event valid against rsh-core's schema (`event.validate()`); the e2e
test checks every stored event. Never replace a raw value: canonical forms go beside it.

**Secrets.** After `credentials`, the event carries no clear secret. Do not copy credential
material from elsewhere; the committer redacts any clear secret that reaches it and flags the
event, but that is a safety net, not a channel.

## 4. Emitting records

```rust
item.derive("attribute", DerivedRecord::Finding(f), true);   // key <item key>/attribute/finding/<n>
cx.emit(key, hints, vec![Derived::published(key2, record)]); // a carrier, for another key or a tick
```

`DerivedRecord` variants: `Session`, `Visit`, `Finding`, `TokenTrip`, `EnrichmentUpdate`,
`Credential`, `Quarantine`, `Link`, `Alert`, `Indicator`, `Publication`, `Event` (a
pipeline-made event, written to the event store), `Custom { kind, body }` (until a typed
variant is added). Every record goes to the derived-records store; `publish: true` also sends
it on the bus as `<prefix>.<kind>` (sessions: `session.opened|updated|closed`) for the live
feed.

**Where a record lands in rsh-store** (`src/sinks/store/`, table in README.md, "Storage"):

- Every record except `Event` is first written as a *document*: rsh-store's keyed-document
  table, namespace `rsh-workers/<kind>/<shard>`, key the SHA-256 of the record's entity. The
  document holds the tagged record JSON (only its digest and length above 1 MiB), so nothing
  is lost when no typed table exists. `Session` and `Visit` documents are versioned (the
  highest `version` wins, compare-and-set; a `superseded` visit replaces only a document that
  exists); every other record is written once under its idempotency key. A replay after a
  crash may process messages in another order, so a version must not be a count of what was
  processed: derive it from what the record contains (sessions and visits raise it to the
  latest arrival).
- Some records are also *projected* onto rsh-store's typed entities (alerts, actors,
  campaigns, actor links, honeytoken trips, published indicators, objects), with idempotent
  ids derived from the record's own keys and read-merge-write with optimistic concurrency.
  A projection the store refuses (a constraint) is kept as a `projection_failure` document;
  an unavailable store fails the batch, which is retried and blocks the acknowledgement.

**Adding a record with its storage.** (1) Add the variant to `records.rs` (serde, bounded
fields, no secret). (2) Add a `DocKind` in `sinks/store/docs.rs` (`doc_kinds!`) and its
retention in `DocRetention::default`. (3) Map it in `sinks/store/mapping.rs`: `doc_of` (entity
and mode: once, or versioned for records that are updated over time) and, if a typed rsh-store
entity fits, a `Projection` built from validated, bounded fields (never let record content
choose a table, a namespace or an id: ids come from `ids::derived_id` over the record key).
(4) Write the row in `sinks/store/derived.rs` with a merge rule that is idempotent and keeps
analyst edits. (5) Extend `tests/it/store_sinks.rs` (rows once, replay changes nothing,
hostile records do not panic) and the README table.

**Keys make outputs idempotent.** Writing a key twice has no further effect, so a key must be
the same every time the same input is processed, and different for different records:
`item.derive` builds `<item key>/<stage>/<kind>/<n>` for you. For carriers and for records
about an entity rather than an event, build a content key: `session:<sid>:<epoch>:v<version>`,
`visit:<id>:v<version>`, `credentials:sweep:<kind>:<hash>`. Never use wall-clock time or
`env.random` in a key.

**Randomness and time.** Identifiers that end up in outputs come from
`cx.item_env(item)`: an `Env` whose randomness is seeded by the item's bytes, key and stage, so
a redelivered message produces the same ids. Time comes from `cx.now()` or the event; never
from the system clock directly.

**Carriers.** A carrier is an item with records and no event: a session closed by inactivity,
a late enrichment result, a finding from a periodic sweep. It follows the item (or tick) that
created it through the remaining stages of the lane, then is routed by its `PartitionHints`
like any item, so stages after yours see it in order. Set `sees_carriers: true` to receive
them (cluster, alert and publish do: they need closed session records).
Inspect `item.derived` to find the records you care about.

## 5. Ordering and keys

Items are routed onto `pipeline.lanes` ordered lanes by `stable_hash(seed, key) mod lanes`,
where the key is chosen by `partition`:

| Partition | Key (fallbacks) | Use |
|---|---|---|
| `Any` | joins the previous stage's segment | stateless stages |
| `Producer` | producer → source → session → decoy | per-node accounting |
| `Source` | source → session → producer → decoy | per-attacker windows, visits |
| `Session` | session → source → producer → decoy | per-session state |
| `Decoy` | decoy → session → producer → source | per-decoy baselines |
| `Single` | one lane | global detectors (credential brute force across decoys) |

All items of one key reach the same lane instance in input order; a lane calls one stage
instance sequentially, so per-lane state needs no locking. Consecutive stages with the same
partition form one segment; a change of partition inserts a merge that restores input order
first. A `Single` stage is a throughput ceiling: keep it cheap.

Two times matter, and they are not the same:

- **What happened** is the event's time (`sessionise::activity_time`: the timestamp, or the
  ingestion time for flagged clocks). Summaries, durations and detector windows use it.
- **How far the lane has got** is bus time: when the lane's items reached the bus
  (`sessionise::arrival_time`). Anything that ends because nothing more arrived (a session, a
  visit, a cluster window) expires on it. A farm that was cut off, or a backlog the workers
  drain, delivers old events late; on event time they would end what they belong to after its
  first event.

Never expire on `cx.now()` in `on_tick`. The lane may still have older messages to process.
Use `cx.tick_floor_ms()`: the bus time the lane is known to have reached (the wall clock only
while the source is idle and nothing waits). Bus stamps do not change on redelivery, so a
replay expires the same things. Late and out-of-order events exist: decide explicitly what
they do to your windows.

## 6. Keeping state

```rust
fn snapshot(&self) -> Result<Option<Vec<u8>>, StageError>;  // at a checkpoint barrier
fn restore(&mut self, snapshot: &[u8]) -> Result<(), StageError>; // before the first item
```

Checkpoints are aligned barriers: when `snapshot` runs, every item before the barrier has been
processed by your instance and none after it. The bytes are stored per stage and lane through
the configured `StateBackend` (memory, bus KV bucket in chunks, file, or rsh-store's keyed
documents in chunks behind a compare-and-set head) together with the pipeline's own state,
and the bus messages covered are acknowledged only after the commit. On restart, `restore`
receives the bytes of the same lane.

Two hooks frame a checkpoint:

```rust
fn before_snapshot(&mut self, checkpoint: u64) {}                // just before `snapshot`
async fn on_checkpoint_committed(&mut self, checkpoint: u64) {}  // once it is durable
```

`on_checkpoint_committed` runs on your lane after the state backend has committed the
checkpoint (and after the final one when draining, before `shutdown`), once per checkpoint, in
increasing order; a panic in it is contained. Use the pair for effects that must not happen
before the decision that caused them is durable: mark what a checkpoint covers in
`before_snapshot`, release it in `on_checkpoint_committed` (the `publish` stage's outbox does
this). Never block in the hook: submit to a bounded queue. The lane count and hash seed are
recorded in the checkpoint and a start with a different layout is refused, so keys map to the
same lanes as before. Use serde JSON or a versioned binary format
you can read across releases; return `Ok(None)` for stateless stages.

Bound the state: every map has a configured cap with an explicit policy when reached (evict
oldest, close, count as overflow). Snapshots are full, so their size is what you keep; keep it
to what a restart cannot rebuild. Long-lived reference data (models, baselines shared across
lanes) belongs in your own store, handed in through `Services`, not in lane snapshots.

## 7. Configuration and shared resources

Your section is `stages.<name>` in the workers' configuration. In `registration()`:

```rust
StageRegistration::new(SPEC, |setup| {
    let cfg: MyConfig = setup.parse_config()?;           // serde, deny_unknown_fields, Default
    let model = match setup.services.get::<Arc<MyModel>>() {
        Some(m) => m,                                    // tests and embedders inject it
        None => Arc::new(MyModel::load(&cfg.model_file)?),
    };
    if setup.check_only { /* validate, load files, open nothing */ }
    Ok(Arc::new(move |lane: LaneInfo| Ok(Box::new(MyStage::new(model.clone(), lane)) as Box<dyn Stage>))
        as Arc<dyn LaneFactory>)
})
```

Anything an attacker or an analyst could recognise (lists, thresholds, rules) comes from
configuration files, never constants (rule R1). Validate limits at registration so `--check`
reports them. Metrics: `cx.count("name", n)` and `cx.gauge("name", v)` give per-stage
counters and gauges with your stage label; per-stage throughput, latency, failures, retries,
timeouts, panics, skips and quarantines are recorded for you.

## 8. Testing with the in-memory harness

```rust
use rsh_workers::harness::{Harness, TEST_START_UNIX_SECS};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attribute_marks_exploit_attempts() {
    let mut h = Harness::builder()
        .stage_config("attribute", json!({ "rules_file": "tests/fixtures/illustrative-rules.yaml" }))
        .services(Services::new().with(my_model))
        .start().await.unwrap();
    h.send_event(&event, "farm-1").await.unwrap();   // or send_raw(bytes, producer)
    h.settle().await.unwrap();                       // everything received is committed
    h.tick().await.unwrap();                         // run on_tick on every lane
    let stored = h.stored_events();                  // Vec<(key, Event)>
    let records = h.derived();                       // Vec<(key, DerivedRecord)>
    let live = h.published();
    h.finish().await.unwrap();
}
```

The harness uses `rsh_base::TestEnv` (start `TEST_START_UNIX_SECS`, advance with
`env.advance`), the built-in registry, memory sinks and a memory state backend; `kill()` and a
new harness on the same `state(..)` and sinks simulate a crash and restart. Sample events for
every dataset are in rsh-core's test support (see `tests/it/support/mod.rs`, which also has
the process-wide log capture `support::logs()` and the Docker helpers). Test at least: your
records' keys are stable across a kill/restart (copy the pattern of `tests/it/resilience.rs`),
state survives `snapshot`/`restore`, arbitrary event content does not panic (proptest), and
stored events still validate against the schema. To run against rsh-store, build
`StoreSinks` over `StoreBackends::memory(env)` and pass `HarnessBuilder::custom_sinks`
(`tests/it/store_sinks.rs`).

## 9. Performance expectations

One farm node sustains 2,000 requests per second (docs/01), and the workers serve several
nodes. The built-in chain runs about 17,000 events per second on one machine in a debug build
with the in-memory sinks (`functional::throughput_floor`), and about 7,000 through the
rsh-store sinks over the in-memory doubles (`store_sinks::throughput_through_the_store_doubles`),
each run alone. Aim for well under 50 µs of CPU per item on average in `process`,
no blocking I/O, and no `.await` on a network call inside `process`: a lookup that can be slow
goes to a bounded side lane with a deadline, and its result comes back as a carrier record
(see `stages/enrich`, full path). The time budget is a guard, not a target: an overrun counts
as a failure. A stage that falls behind applies back-pressure to the whole pipeline, which
stops reading the bus; it does not drop.

## 10. The analysis stages

| Stage | Consumes | State | Emits | README |
|---|---|---|---|---|
| attribute | event, canonical forms, fingerprints, source, credential annotation | per session or source windows, in snapshots | `rshoney.attribution`, `rshoney.actor` on the event; `Finding` | `src/stages/attribute/` |
| novelty | event, canonical forms, fingerprints, attribution | baseline shared through `Services`, recent windows in snapshots | `rshoney.novelty` on the event; `Finding` | `src/stages/novelty/` |
| cluster | closed `Session` and `Visit` records (carriers), token trips, fingerprints, credential records | graph in snapshots | `Link`, `Finding` (actor and campaign changes) | `src/stages/cluster/` |
| malware | `rshoney.file` events, object store from `Services` | queue of pending analyses, in snapshots | `Finding`, `Indicator` | `src/stages/malware/` |
| alert | event with attribution, findings on `item.derived`, token trips, session records | rule windows and open alerts, in snapshots | `Alert` (published) | `src/stages/alert/` |
| publish | `Indicator`, `Alert`, closed sessions, malware verdicts; exposure class of the decoy | outbox and publication cursor, in snapshots; delivery ledger in rsh-store | `Publication` | `src/stages/publish/` |
