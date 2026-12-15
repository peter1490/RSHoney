# rsh-store

The persistence layer of RSHoney (docs/05 §7, docs/06 §8): an events store on ClickHouse,
a state store on PostgreSQL, an object store on any S3-compatible service, and per-actor state
with compare-and-set. Each store sits behind an object-safe Rust API. Each has a real backend
and an in-memory double, and one shared conformance suite checks both against the same
expectations.

Depends only on `rsh-base` and `rsh-core` (it uses rsh-core's event envelope, flat projection,
typed ids, `ObjectStore`/`ActorStateStore` ports and `SealedSecret`). TLS is rustls with ring,
and there is no OpenSSL.

## Public API sketch

```rust
// Configuration (serde; RSH_* variables of deploy/dev/README.md; secrets print as [redacted])
let cfg = rsh_store::StoreConfig::from_env()?;

// Events
let events = Arc::new(ClickHouseEventStore::new(cfg.clickhouse.clone(), cfg.retention.clone(), env.clone())?);
events.ensure_schema().await?;                      // DDL + roll-ups + version row
let ingester = Ingester::spawn(events.clone(), env.clone(), cfg.clickhouse.ingest.clone(), observer);
ingester.submit(event).await?;                      // batched, back-pressured, idempotent on event id
trait EventStore { insert, search, aggregate, export, tail, rollup, delete,
                   rebuild_rollups, delete_rollup_rows, health }
// Typed, serde-able queries: Filter (Eq/Ne/Lt/Le/Gt/Ge/In/IsNull/NotNull/Contains/Prefix/Has/
// HasAny/Cidr/Text/And/Or/Not), Aggregation (Count/CountDistinct/TopN/Histogram),
// SearchQuery with keyset Cursor, ExportQuery (streamed), TailQuery, RollupQuery.

// State
rsh_store::state::migrate(&cfg.postgres).await?;    // forward-only, checksummed, advisory-locked
let state = PgStateStore::connect(&cfg.postgres, env.clone())?;   // SET ROLE rsh_app per connection
trait StateStore { now, limits, apply(ChangeSet), get_row, list_rows, count_rows, history,
                   audit_records, claim_outbox, ack_outbox, schema_version, health }
trait StateStoreExt { create, get, get_any, update(expected_revision), delete, restore,
                      list, list_all, verify_audit, append_audit }   // every write audited
// 28 typed entities in state::model (Persona, Sensor, Decoy, DesiredStateDoc, Actor, Campaign,
// Honeytoken, Alert, Case, CaseItem, Indicator, User, RoleGrant, ApiKey, Integration,
// Approval, ObjectRecord, ErasureRequest, ...), Cond incl. Within(network) for addresses.

// Objects (rsh-core ObjectStore + ObjectStoreExt)
let captures = S3ObjectStore::new(&cfg.s3, ObjectKind::Capture, env.clone())?;
captures.ensure_bucket().await?; captures.apply_lifecycle(&cfg.retention).await?;
trait ObjectStoreExt: ObjectStore { put_with(PutOptions{expected, expirable}), put_stream,
    get_stream (verifying), head, delete, list (keyset by digest), set_legal_hold, legal_hold,
    set_expirable, expirable, health }

// Actor state
let actors = PgActorStateStore::from_state_store(&state);
trait CasActorStateStore: ActorStateStore { get_entry, compare_and_set, compare_and_delete,
                                            purge_expired, limits }

// Retention / privacy jobs (each returns a serialisable report, audits, is re-runnable)
let jobs = Jobs { events: events.as_ref(), state: &state, objects: Buckets::new().with(ObjectKind::Capture, &captures),
                  policy: &cfg.retention, actor: "system:retention" };
jobs.expire_credentials().await?; jobs.downsample(2).await?; jobs.expire_captures().await?;
jobs.erase_source(request_id).await?; jobs.set_case_legal_hold(case_id, true).await?;

// Conformance suites for other crates' doubles and backends
conformance::{events, state, objects, actor_state}::run(...)
```

Doubles: `MemoryEventStore`, `MemoryStateStore`, `MemoryObjects`, `MemoryCasActorStateStore`.
Operations: every backend has `health() -> HealthReport` (reachability, schema version and
checksum, latency). A `StoreObserver` gets operation timings, rows, retries and the ingest
queue depth. Errors are classed as `Retryable` or `Permanent` (`StoreError::class`).

## Design and its justification

### Events (ClickHouse)
- **DDL generated** from `rsh_core::event::columns()` (138 columns) plus three store columns
  (`store_event_key`, `store_inserted_at`, `store_text`). `tests/ddl_fresh.rs` fails if
  `deploy/dev/init/*/*.sql` drifts. Run `RSH_UPDATE_SQL=1 cargo test --test ddl_fresh` to
  regenerate.
- **`ReplacingMergeTree` ordered by `(timestamp, store_event_key)`.** The event key is
  `event.id`, or `h:` + the SHA-256 of the document when the event has no id. A re-delivered
  event collapses on merge and reads as one row with `FINAL`. Every query is time-bounded, so a
  time-first key prunes partitions and granules, and "newest first" pages and the live feed
  read in order.
- **Daily partitions** (`toDate(timestamp)`). TTL deletes and tier moves work by the day, an
  insert touches one or two partitions, and 13 months comes to about 400 partitions.
- **Codecs.** `Delta+ZSTD` on timestamps, `ZSTD(1)` elsewhere, `LowCardinality` on
  vocabularies, `IPv6` for every address (IPv4-mapped).
- **Skip indexes.** Bloom filters on the identifiers analysts pivot on (event key, session,
  transaction, addresses, decoy, actor, user, hashes, JA4/HASSH, vulnerability, alert,
  honeytoken). An n-gram bloom filter on the free-text haystack. Min-max on severity and
  novelty.
- **No projections**, because `FINAL` reads cannot use them.
- **Merge memory.** Small parts stay compact (`min_bytes_for_wide_part` 128 MiB) and granules
  are capped at 2 MiB. Merges that produce wide parts are forced onto the vertical algorithm
  (`vertical_merge_algorithm_min_rows_to_activate = 0`). Horizontally, one merge of 75 000
  events opened about 200 column streams at once, peaked at about 610 MiB, and failed in a loop
  inside a 1 GB server while inserts kept succeeding. The same merge done vertically peaked at
  37 MiB. `ensure_schema` re-applies these settings with `MODIFY SETTING`, so tables created
  earlier pick them up.
- **Roll-ups** are `AggregatingMergeTree` tables fed by materialised views:
  `<table>_hourly` (overview), `_source_daily` (per address, personal data),
  `_credential_daily` (carries the secret hash), `_username_daily` (kept after credentials
  expire) and `_vuln_daily`. `rebuild_rollups(range)` recomputes whole days, because the views
  count re-delivered events twice until a rebuild.
- **Retention as TTL**, with periods from `RetentionPolicy`: credential events expire after
  90 days, all events after 395, roll-ups after their own period. An optional move to a cold
  volume needs a storage policy.
- **Ingest.** A bounded queue (back-pressure: `submit` waits, `try_submit` fails). Batches are
  cut by rows, bytes or linger time. Inserts are idempotent: each batch carries a token
  (`insert_deduplication_token`) and the key collapses duplicates. Transient errors retry with
  back-off, and permanent ones bisect the batch to isolate the bad row.
- **Queries.** Every value is a ClickHouse query parameter (proptest:
  `fuzz::hostile_filters_never_reach_sql_text`). Column names resolve through a registry.
  Each query has a time and row limit (`QueryLimits`), uses keyset pagination on
  `(timestamp, key)`, and exports stream.

### State (PostgreSQL)
- **Migrations.** Forward-only and checksummed (`rsh_schema_migrations`), applied under an
  advisory lock, one transaction each. A changed checksum or an unknown version in the database
  stops the migrator. The init files in `deploy/dev/init/postgres/` are the same migrations
  plus their ledger rows.
- **Generic rows.** Entities are declared once with `entity!`, which produces the struct,
  `TableSpec`, DDL and codec. Every table has `revision` for optimistic concurrency,
  `created_at`/`updated_at`, and `deleted_at` where the table soft-deletes. History tables
  (JSON snapshots) exist for desired-state documents, alerts, cases and approvals. JSONB is
  used only for open shapes: the desired-state document, details, reports and sealed secrets.
- **Audit log.** Append-only with a SHA-256 hash chain (`rsh-store/audit/v1`, previous hash,
  sequence, microseconds and length-prefixed fields). The sequence is gapless under an
  advisory lock. The app role `rsh_app` has SELECT and INSERT only, and triggers refuse
  UPDATE, DELETE and TRUNCATE even from the owner. `verify_audit` detects tampering.
- **Transactional outbox.** Messages are written in the same transaction as the change and
  claimed with `FOR UPDATE SKIP LOCKED` under a lease.
- **Timestamps** are truncated to microseconds in both backends, to match `timestamptz`.

### Objects (S3)
- **Client: `rusty-s3`** (BSD-2-Clause), which is sans-IO: it builds presigned SigV4 URLs
  and parses XML. Requests go through the crate's own `reqwest` + rustls client. `aws-sdk-s3`
  brings in the whole Smithy runtime, and `object_store` cannot configure buckets (lifecycle,
  object lock).
- **Keys** are `<prefix>sha256/<2 hex>/<64 hex>`.
- **Writes.** The digest is computed on write and compared with the caller's claim
  (`PutOptions::expected`). `x-amz-checksum-sha256` lets the server verify single PUTs, and
  `Content-MD5` covers each part. An existing object is not rewritten.
- **Multipart** above `multipart_threshold`, with at most one part buffered. If the digest is
  unknown, the upload goes to `staging/` and is then copied into place. If the claimed digest
  does not match, the multipart upload is aborted and nothing becomes visible.
- **Reads** are verified. `get` (bounded by `max_in_memory_bytes`) returns
  `Integrity`. The stream from `get_stream` ends with `Err(Integrity)` if the bytes do not
  match.
- **SSE** (`AES256` or `aws:kms` with a key id) and **object-lock retention** (mode and days)
  come from `S3Config`. Legal holds go through object lock, and `delete` refuses while a hold
  is set.
- **Lifecycle rules** come from `RetentionPolicy`: abort incomplete uploads, expire staging,
  expire non-current versions, an optional storage-class transition, and in the captures
  bucket, expire objects tagged `rsh-retention=expire` after `captures_days`. Captures that
  could be evidence are deleted by the job, which checks flags, cases and holds, not by an
  untagged rule.

### Actor state
- The `actor_state` table stores values with an expiry (from `Env` wall-clock time).
  Revisions come from one sequence, so there is no ABA problem.
- Writes to a namespace are serialised by an advisory lock. This makes compare-and-set atomic
  and the per-namespace entry limit (`ActorStateLimits::max_entries`) exact.

### Jobs (docs/06 §8)
These are the interpretations, and they are assumptions:
- Credentials are the `rshoney.credential` events plus `_credential_daily`, deleted after
  `credentials_days`. User names stay in `_username_daily`, which is never rebuilt over days
  older than the credential period.
- `aggregates_days` defaults to 1825 days, because the document says "aggregated" without a
  period.
- Captures are deleted after `captures_days` unless flagged, under a legal hold (state flag
  or object lock), referenced by any case item (digest, object or session) or above `low`
  severity.
- Erasure deletes events whose source falls in the network, the `_source_daily` rows of the
  addresses found, objects, records and honeytoken trips. It spares held case evidence (event
  ids, sessions, objects). Alerts are counted for review, not changed.

## Verified against real systems (in throwaway containers, same images as compose.yaml)
- **ClickHouse 26.8.**
  - The init SQL applies twice.
  - Schema, health, and wrong credentials → `Forbidden`.
  - Byte-for-value round trip of every dataset's sample event.
  - Idempotent re-insert and roll-ups.
  - Differential queries against the memory store (4000 events, every filter and
    aggregation).
  - Hostile strings in every filter position.
  - Pagination stable under concurrent inserts.
  - Tail, export, delete.
  - The conformance suite.
  - A load test of 300 000 events on a fresh server: 12.8k events/s in 10 000-event batches,
    console queries 4–46 ms, and no failed background merge.
- **PostgreSQL 18.7.**
  - The init SQL applies twice and the migrator recognises it.
  - Migrations from empty, run twice.
  - Checksum-mismatch and unknown-version detection.
  - State and actor-state conformance.
  - Audit permissions (`rsh_app` gets 42501, the owner is blocked by the trigger).
  - Concurrent updates: one winner, nine `Conflict`.
  - Audit tamper detection.
- **RustFS 1.0.7.**
  - Buckets and health.
  - Conformance on a plain bucket and on an object-lock bucket (legal hold).
  - Multipart: 13 MiB goes up as 3 parts, and the staging object is cleaned up.
  - Hash mismatch detected after tampering behind the store's back (single and multipart
    objects).
  - Lifecycle applies and reads back.
  - Wrong secret → `Forbidden`.

Not verified: AWS S3 itself (SSE-KMS, object-lock compliance mode, lifecycle transitions),
ClickHouse cold-volume moves (they need a storage policy), and the ClickHouse TTL firing (the
test window is shorter than the merge interval).

## Known gaps
- The ClickHouse test container is capped at 1 GB and uses a test-only memory ratio override
  (`tests/fixtures/clickhouse-test-memory.xml`). Production ClickHouse should have at least
  2 GB. ClickHouse 26 lowers its hard limit as resident memory grows
  (`memory_worker_dynamic_hard_limit`). After the nine functional steps the limit stood at
  about 500 MiB, just above the memory held in the allocator, and dropping their tables did not
  raise it. That is why the load step runs on its own server. A long-running 1 GB node may hit
  the same ceiling, so this needs watching under real traffic.
- `put_stream` without a claimed digest is limited to 5 GiB (single `CopyObject`). Pass
  `expected` for larger objects.
- Erasure cannot exempt held events that have no `event.id` (content key `h:…`) except
  through their session. The roll-up rows of addresses that appear only in roll-ups (their
  events already expired) are deleted only for single-address subjects.
- Alert rows and history snapshots that mention an erased address are not rewritten.
- Outbox sequence numbers can have gaps in PostgreSQL (rolled-back transactions). Consumers
  must not assume they are contiguous.
- No `UploadPartCopy`, `ListObjectVersions` or version purge: deleting in a versioned bucket
  leaves a delete marker, and the lifecycle rule expires the old versions.
