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
// Session lists at scale (Rollup::SessionDaily, ClickHouse):
let rows = events.rollup(&SessionSummary::query(range, filters, SessionOrder::LastSeen, 100)).await?;
let sessions: Vec<SessionSummary> = rows.iter().filter_map(SessionSummary::from_row).collect();

// State
rsh_store::state::migrate(&cfg.postgres).await?;    // forward-only, checksummed, advisory-locked
let state = PgStateStore::connect(&cfg.postgres, env.clone())?;   // SET ROLE rsh_app per connection
trait StateStore { now, limits, apply(ChangeSet), get_row, list_rows, count_rows, history,
                   audit_records, claim_outbox, ack_outbox, schema_version, health,
                   query_rows(table, &RowQuery) -> SortedPage,          // sorted, keyset-paged
                   aggregate_rows(table, &RowFilter, include_deleted, &RowAggregate) }
// RowFilter (And/Or/Not/Cond/Text{Equals|Contains|Prefix|Glob, Unicode case folding}),
// RowSort (Natural | CaseInsensitive | Ranked(values)), RowCursor, RowAggregate
// (Count/CountDistinct/Min/Max/Top). Both have default bodies that refuse, so other
// implementations of StateStore keep compiling.
trait StateStoreExt { create, get, get_any, update(expected_revision), delete, restore,
                      list, list_all, verify_audit, append_audit }   // every write audited
// 28 typed entities in state::model (Persona, Sensor, Decoy, DesiredStateDoc, Actor, Campaign,
// Honeytoken, Alert, Case, CaseItem, Indicator, User, RoleGrant, ApiKey, Integration,
// Approval, ObjectRecord, ErasureRequest, ...), Cond incl. Within(network) for addresses.
// Pipeline tables (state::pipeline, migration 0003; model::all_tables() lists them with the
// rest): SessionRow (sessions), VisitRow (visits), FindingRow (findings), SourceLinkRow
// (source_links), AlertDetails (alert_details, same id as the alerts row, with history).
// Intake tables (migration 0004, model::all_tables()): CredentialRow (credential_records),
// EnrichmentRow (enrichment_updates), QuarantineRow (quarantines).
// Migration 0005 indexes (created_at, id) on alert_details, honeytoken_trips and objects, for
// readers that follow new rows (`ORDER BY created_at, id`).
// Typed sorted reads: StateStoreExt::query_records::<E>(&RowQuery) -> SortedRecords<E>.
// Op::RewriteHistory { table, id, revision, snapshot }: rewrites one history snapshot
// (erasure only; audited by the caller).

// Objects (rsh-core ObjectStore + ObjectStoreExt)
let captures = S3ObjectStore::new(&cfg.s3, ObjectKind::Capture, env.clone())?;
captures.ensure_bucket().await?; captures.apply_lifecycle(&cfg.retention).await?;
trait ObjectStoreExt: ObjectStore { put_with(PutOptions{expected, expirable}), put_stream,
    get_stream (verifying), head, delete, list (keyset by digest), set_legal_hold, legal_hold,
    set_expirable, expirable, health,
    versions(sha) -> Vec<ObjectVersion>, purge_versions(sha) -> u64 }   // default bodies

// Actor state
let actors = PgActorStateStore::from_state_store(&state);
trait CasActorStateStore: ActorStateStore { get_entry, compare_and_set, compare_and_delete,
    keys_after(namespace, after: Option<&str>, limit), purge_expired, limits }

// Retention / privacy jobs (each returns a serialisable report, audits, is re-runnable)
let jobs = Jobs { events: events.as_ref(), state: &state, objects: Buckets::new().with(ObjectKind::Capture, &captures),
                  policy: &cfg.retention, actor: "system:retention" };
jobs.expire_credentials().await?; jobs.downsample(2).await?; jobs.expire_captures().await?;
jobs.holds_events().await?;                  // does a case keep events from an age rule?
// Retention on stores that exist already (EventStore, ObjectStoreExt)
events.apply_retention(&policy, delete_events).await?;   // false: no delete rule, moves only
events.retention_drift(&policy, delete_events).await?;   // [] when the tables read as that
captures.apply_retention(&policy).await?;                // the bucket's lifecycle rules
captures.retention_drift(&policy).await?;                // [] when the bucket reads as that
jobs.erase_source(request_id).await?; jobs.set_case_legal_hold(case_id, true).await?;

// Conformance suites for other crates' doubles and backends
conformance::{events, state, query, objects, actor_state}::run(...)
```

Doubles: `MemoryEventStore`, `MemoryStateStore`, `MemoryObjects`, `MemoryCasActorStateStore`.
Operations: every backend has `health() -> HealthReport` (reachability, schema version and
checksum, latency). A `StoreObserver` gets operation timings, rows, retries and the ingest
queue depth. Errors are classed as `Retryable` or `Permanent` (`StoreError::class`).
PostgreSQL's answers of a failover or a shutdown (a read-only or recovering server, 25006 and
its class, a terminated or refused connection, serialisation and deadlock aborts, resource
errors) are `Unavailable`; through the port, so are a missing or changed schema and refused
permissions, which a migration or a grant cures. A caller gives up on a write only when the
store says the write itself is wrong (`Invalid`, `LimitExceeded`).

## Design and its justification

### Events (ClickHouse)
- **DDL generated** from `rsh_core::event::columns()` (138 columns), three store columns
  (`store_event_key`, `store_inserted_at`, `store_text`) and the derived columns of the client
  SYN. `tests/ddl_fresh.rs` fails if
  `deploy/dev/init/*/*.sql` drifts. Run `RSH_UPDATE_SQL=1 cargo test --test ddl_fresh` to
  regenerate.
- **Client SYN columns** (`rshoney_connection_client_syn_*`, 26, all nullable): headers, port
  state, IP fields, TCP window, sequence numbers, flags, layout, MSS, window scale,
  SACK-permitted, timestamp pair and the parser's flags, taken from
  `rshoney.connection.client_syn` of the event document (the option list itself stays in
  `event_json`). `PreparedEvent::derived` carries them; queries filter, aggregate and select
  them by name, and the default projection leaves them out. An existing table gains them
  through the `ADD COLUMN IF NOT EXISTS` statements of `ensure_schema` or the init SQL; rows
  written before read as null.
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
  expire), `_vuln_daily` and `_session_daily` (one row per session, decoy, address and day:
  events, credential attempts, commands, files, exploit events, highest novelty, first and
  last event). `rebuild_rollups(range)` recomputes whole days, because the views count
  re-delivered events twice until a rebuild. `ensure_schema` creates a roll-up added later
  (such as `_session_daily`), but its view only sees new events: rebuild the days before.
- **Retention as TTL**, with periods from `RetentionPolicy`: credential events expire after
  90 days, all events after 395, roll-ups after their own period. An optional move to a cold
  volume needs a storage policy. `apply_retention` changes the TTL of existing tables and
  `retention_drift` reads them back (`system.tables`, the TTL clause parsed, since column
  comments may hold the word). `delete_events = false` keeps the events table without a delete
  rule (evidence of a case). The DDL sets no delete rule, and `ensure_schema` never adds one:
  a new table deletes nothing until `apply_retention`, an existing one keeps what it has.
  `remove_delete_rules` takes them off (move rules stay); `count_matching` counts what a delete
  would remove, over any range.
- **Parts keep their own expiry.** A stored part records when it expires, so a new TTL does not
  protect rows already written until `ALTER TABLE .. MATERIALIZE TTL` has recalculated them
  (`materialize_ttl_recalculate_only = 1`). `apply_retention` runs it when a rule changed or parts
  are stale. `retention_drift` answers a `RetentionDrift`: `rules` (the definition differs, or a
  TTL mutation fails) and `pending` (a mutation runs, or parts in `system.parts` still carry old
  periods). Only an empty `pending` means the rows themselves are protected. A TTL change runs
  between `SYSTEM STOP TTL MERGES` and `START` (the recalculation is waited for, 30 s at most),
  so no background merge drops rows under the old period meanwhile; the merges are started
  again after a failure too, and by `ensure_schema` and `resume_expiry`. The user needs the
  `SYSTEM TTL MERGES` privilege.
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
- **Pipeline tables (migration 0003).** The workers' store sink writes the session and visit
  summaries, findings, source links and alert details there; the API lists them. They are
  typed rows, not documents, so filters, sort and paging run in the database. They are not in
  `model::tables()`, whose set is frozen with migration 0002 (a unit test checks it);
  `model::all_tables()` and `model::table(name)` include them. A unit test checks migration
  0003 against their specifications in the same way.
- **Sorted queries.** `query_rows` takes a filter tree, up to 4 sort keys, a direction for the
  final `id` tie-break, and a keyset cursor (`RowCursor`: one value per sort key plus the id).
  Missing values sort last in both directions. Text sort keys compare by code point
  (`COLLATE "C"`). `CaseInsensitive` sorts by the lower-cased text, then by the text itself.
  `Ranked` sorts by position in a list, with unlisted values after the listed ones.
  Addresses use PostgreSQL's `inet` order (IPv4 first). A text array sorts by its first
  element.
  - Text tests lower-case both sides with full Unicode case mapping: the needle with Rust's
    `str::to_lowercase`, the column with `lower(… COLLATE pg_unicode_fast)`. That needs
    PostgreSQL 18, where `pg_unicode_fast` applies the final-sigma rule as Rust does.
  - Globs keep `%`, `_` and `\` literal.
  - Every value is bound, and only column names from the table specification are spliced
    in.
  - Limits: 512 filter nodes, depth 40, 4 KiB text values, 64 ranks, 1000 top groups, and
    `max_list_rows` per page.
  - The double implements the same semantics, and `conformance::query` checks both
    backends.
- **API-owned configuration (decision).** Rules, routes, webhooks, cases, fleet objects and
  settings that only `rsh-api` reads stay generic rows (`settings`, key `api/<collection>/<key>`,
  bounded by each collection's declared capacity). An entity gets a typed table only when
  another component reads it or a list must scale past what a bounded in-memory filter
  handles. Today that is honeytokens (the workers' trip projection), feeds and published
  indicators (the publish stage), alerts (`alerts` + `alert_details`), and the pipeline
  tables above.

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
  unknown, the upload goes to `staging/` and is then copied into place (`CopyObject` up to
  5 GiB, `UploadPartCopy` parts of 1 GiB or more above, with the store's write headers). If the claimed digest
  does not match, the multipart upload is aborted and nothing becomes visible.
- **Reads** are verified. `get` (bounded by `max_in_memory_bytes`) returns
  `Integrity`. The stream from `get_stream` ends with `Err(Integrity)` if the bytes do not
  match.
- **SSE** (`AES256` or `aws:kms` with a key id) and **object-lock retention** (mode and days)
  come from `S3Config`. Legal holds go through object lock, and `delete` refuses while a hold
  is set. `versions` reads `ListObjectVersions` for one key; `purge_versions` deletes every
  version and delete marker (refused under a legal hold; a version still under object-lock
  retention fails the call, never bypassed).
- **Lifecycle rules** come from `RetentionPolicy`: abort incomplete uploads, expire staging,
  expire non-current versions, an optional storage-class transition, and in the captures
  bucket, expire objects tagged `rsh-retention=expire` after `captures_days`. Captures that
  could be evidence are deleted by the job, which checks flags, cases and holds, not by an
  untagged rule. `retention_drift` reports every enabled rule that is not exactly one of these,
  including what the crate never writes (an expiry at a date, a transition of old versions, a
  size filter, a second action added to one of its rules). A disabled rule is ignored unless it
  is one of ours, which is then reported as not in place.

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
- One rule for every delete, in the `jobs` module header: older than the stored period,
  retention applied, and referred to by no case that is open, on legal hold or inside its legal
  period. A closed case is inside it until `retain_until`, or with none set until `closed_at` +
  `case_legal_days` (default 395: an assumption, the plan names no legal period).
  `expire_credentials` and `downsample` spare the events such cases refer to (event ids, content
  keys, session ids, the sessions of attached alerts and of alerts that name the case in
  `alerts.case_id` or `alert_details.case_id`, and events about an attached file digest) and the
  credential rows of those sessions.
  `expiry_preview` counts what the three jobs would delete now.
- Sessions, visits, findings, source links and alerts rows have no period and are not expired;
  the audit log is never deleted.
- Captures are deleted after `captures_days` unless flagged, under a legal hold (state flag
  or object lock), referenced by any case, however old (digest, object, session, or a session of
  an alert of the case) or above `low` severity. `keep_case_objects` takes the expiry tag off
  such files, since a bucket rule cannot see cases; `set_case_legal_hold` marks them.
- Erasure deletes events whose source falls in the network, the `_source_daily` and
  `_session_daily` rows of the network (by address range in ClickHouse, else by the
  addresses found), objects (every version), records and honeytoken trips, the pipeline and
  intake rows (sessions, visits, findings, source and actor links, credential records,
  enrichment updates, quarantines). It spares the evidence of cases on legal hold only (an
  open case is no reason to refuse an erasure): event ids, content keys (`h:…`), sessions (those
  of attached alerts included) and objects. Alert rows, alert details and their history snapshots are
  rewritten with the addresses replaced by `[erased]` (`ERASED`). Text is matched after
  reading zero-padded IPv4 numbers as decimal and undoing up to two rounds of
  percent-encoding; IPv4-mapped spellings are the same address, also as the subject. An IPv6
  address is found behind a label that reads like hexadecimal (`source:…`, `added:…`). Keys of
  JSON objects are redacted as their values are. Rows are found by parts every notation of a
  known address has (any `%`, for encoded characters), then matched exactly. A run stops after
  a bounded number of rows and reports `more` with the place it reached
  (`ErasureReport.resume`), where the next run of the request goes on; the request is completed
  only when nothing is left. That place covers the passes over `sessions`, `visits`,
  `findings`, `credential_records` and `enrichment_updates` too (`RowPosition`): rows a legal
  hold keeps are passed once, however many there are, and counted over all the runs
  (`sessions_held` and the like). Objects and honeytoken trips are still listed whole, so a
  network with more of them than one run takes (100,000) ends in an error.

## Verified against real systems (in throwaway containers, same images as compose.yaml)
- **ClickHouse 26.8.**
  - The init SQL applies twice.
  - `retention_holds_and_migrations`: a new table has no TTL; `ensure_schema` during a hold
    leaves every row; `remove_delete_rules` protects rows that already carried a date; a TTL
    change stops the merges and starts them again after a refused change.
  - Schema, health, and wrong credentials → `Forbidden`.
  - Retention changed on an existing schema, both ways, and lengthened on rows already stored
    (`retention_lengthened`: without the recalculation the parts keep the old date).
  - `apply_retention` with and without the delete rule, `retention_drift` reading it back as
    the server writes it (`toDateTime(timestamp) + toIntervalDay(N) [WHERE ...]`), and a
    hand-made change to a TTL reported as drift.
  - A table without the client SYN columns gains them; old rows read as null, new ones read
    and filter as in the double.
  - Byte-for-value round trip of every dataset's sample event.
  - Idempotent re-insert and roll-ups.
  - Differential queries against the memory store (4000 events, every filter and
    aggregation).
  - Hostile strings in every filter position.
  - Case-insensitive `Contains` with full Unicode folding (`lowerUTF8`, final sigma included),
    the same as the double's `str::to_lowercase`.
  - Pagination stable under concurrent inserts.
  - Tail, export, delete.
  - The conformance suite.
  - A load test of 300 000 events on a fresh server: 12.8k events/s in 10 000-event batches,
    console queries 4–46 ms, and no failed background merge.
- **PostgreSQL 18.7.**
  - The init SQL applies twice and the migrator recognises it.
  - Migrations from empty, run twice; a database at migration 4 gains the three indexes of
    migration 5. (That the planner uses them was not looked at: no measurements.)
  - Checksum-mismatch and unknown-version detection.
  - State and actor-state conformance, the keyed-document cursor (`keys_after`: byte order,
    expired keys) and the port's revision methods included.
  - Sorted-query conformance, identical to the double: Unicode folding (É, final sigma),
    literal glob metacharacters, quote, comment, separator and dollar-quote sequences as
    data, ranked, inet, array and case-insensitive orders, nulls last, every page size from 1
    to 3, and aggregates.
  - Audit permissions (`rsh_app` gets 42501, the owner is blocked by the trigger).
  - Concurrent updates: one winner, nine `Conflict`.
  - Audit tamper detection.
  - A read-only database and a missing table answer `Unavailable` through the port. A real
    failover between two servers was not staged.
- **RustFS 1.0.7.**
  - Buckets and health.
  - Conformance on a plain bucket and on an object-lock bucket (legal hold).
  - Multipart: 13 MiB goes up as 3 parts, and the staging object is cleaned up.
  - `UploadPartCopy`: a 12 MiB object copied in three 5 MiB parts keeps its bytes; a missing
    source leaves nothing. (The request sequence for objects above 5 GiB, and its failures,
    are tested against an in-process double.)
  - A versioned bucket: `delete` leaves a marker, `purge_versions` removes every version and
    marker, and refuses under a legal hold or a governance retention.
  - Hash mismatch detected after tampering behind the store's back (single and multipart
    objects).
  - Lifecycle applies and reads back (`retention_drift` reports a changed policy and is empty
    again once applied).
  - Wrong secret → `Forbidden`.

Not verified: AWS S3 itself (SSE-KMS, object-lock compliance mode, lifecycle transitions),
ClickHouse cold-volume moves (they need a storage policy). The TTL firing by itself is seen
only as a result of `MATERIALIZE TTL` (the test window is shorter than the merge interval).

## Known gaps
- The ClickHouse test container is capped at 1 GB and uses a test-only memory ratio override
  (`tests/fixtures/clickhouse-test-memory.xml`). Production ClickHouse should have at least
  2 GB. ClickHouse 26 lowers its hard limit as resident memory grows
  (`memory_worker_dynamic_hard_limit`). After the nine functional steps the limit stood at
  about 500 MiB, just above the memory held in the allocator, and dropping their tables did not
  raise it. That is why the load step runs on its own server. A long-running 1 GB node may hit
  the same ceiling, so this needs watching under real traffic.
- Erasure rewrites addresses in alerts by text match (the addresses found, plus the subject
  network's when it has at most 4096). For a larger network every alert, alert detail, source
  link and actor link is read once (in runs of bounded size). Other notations (octal or integer IPv4, `[::]`-style
  compression of an IPv4 address into a longer IPv6 one) are not recognised; a zero-padded
  number is read as decimal, not octal. Text rows the probes list but do not change count
  towards a run's row limit. A row written behind a run's cursor while the request is being
  carried out is not read again by it. Other documents (case notes, approvals, reports in JSON settings)
  are not rewritten.
- The memory double cannot delete a roll-up network without enumerating it (at most 4096
  addresses); larger networks fall back to the addresses found in the events.
- `_session_daily` gives the session lists at scale, but the console reads the PostgreSQL
  `sessions` rows (one per session) for the detail and lists today; moving the lists is the
  API's change. A session spanning midnight has one row per day; the query merges them.
- The generated init SQL in `deploy/dev/init/` was regenerated for migrations 0004 and 0005
  and the roll-up (`RSH_UPDATE_SQL=1 cargo test --test ddl_fresh`); regenerate it after any new
  migration.
- Both keyed-document stores implement rsh-core's `ActorStateStore` revision methods
  (`supports_revisions`, `get_revisioned`, `compare_and_swap`, `delete_if_revision`) over
  `CasActorStateStore`, atomically (PostgreSQL: advisory lock and `FOR UPDATE` in one
  transaction). Port revisions are the store's revisions as `u64`; an expected revision
  above `i64::MAX` never matches.
- `keys_after(namespace, after, limit)` pages in byte order; a key written behind the cursor is
  seen on the next pass.
- Outbox sequence numbers can have gaps in PostgreSQL (rolled-back transactions). Consumers
  must not assume they are contiguous.
- `delete` in a versioned bucket only adds a delete marker (the lifecycle rule expires the old
  versions); erasure uses `purge_versions`, which handles at most 10 000 versions of one object
  per call.
