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
                   rebuild_rollups, delete_rollup_rows, health,
                   // retention (all with default bodies that refuse)
                   apply_retention, retention_drift, remove_delete_rules(limit), count_matching,
                   reference_mark, set_references, add_protected, drop_references,
                   count_sparing, days_sparing, start_delete, delete_sparing,
                   pending_deletes, cancel_deletes, sessions_matching,
                   // large reference sets written in parts, and session lists
                   open_references, append_references, seal_references, session_list }
// Typed, serde-able queries: Filter (Eq/Ne/Lt/Le/Gt/Ge/In/IsNull/NotNull/Contains/Prefix/Has/
// HasAny/Cidr/Text/And/Or/Not), Aggregation (Count/CountDistinct/TopN/Histogram),
// SearchQuery with keyset Cursor, ExportQuery (streamed), TailQuery, RollupQuery.
// Session lists from the daily roll-up: filters, either direction, keyset pages.
let q = SessionListQuery { range, sessions: vec![], decoys: vec![], source: None,
    at_least: SessionMinimums::default(), active_before: None, order: SessionOrder::LastSeen,
    ascending: false, after: None, limit: 100 };
let page = events.session_list(&q).await?;          // SessionPage { items, next }
// The first rows of an order without paging (no filters but the dimensions):
let rows = events.rollup(&SessionSummary::query(range, filters, SessionOrder::LastSeen, 100)).await?;
// Client SYN pivots: who else announced this TCP/IP stack?
if let Some(fp) = SynFingerprint::from_event(&event) {
    events.search(&fp.events_query(range, SynMatch::default(), 100)).await?;
    events.aggregate(&fp.sources_query(range, SynMatch::default(), 100)).await?;
}
events.aggregate(&layouts_query(range, 50)).await?;  // the commonest option layouts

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
// Migration 0006 adds sessions_total and sessions_cut to alert_details and its history.
// Typed sorted reads: StateStoreExt::query_records::<E>(&RowQuery) -> SortedRecords<E>.
// Op::RewriteHistory { table, id, revision, snapshot }: rewrites one history snapshot
// (erasure only; audited by the caller).
// Records rsh-api keeps in `settings` (key `api/<collection>/<key>`, ids in a range of each
// collection): api_records(state, collection, max) -> Vec<ApiRecord>, all of them or an error;
// api_collection_range(collection). Read by rsh-workers for the console's configuration.
// Miss records (state::misses): record_misses(state, &[MissSighting], &MissLimits) ->
// MissReport, purge_miss_marks(state, &limits, max), api_record_id, api_record_row.

// Objects (rsh-core ObjectStore + ObjectStoreExt)
let captures = S3ObjectStore::new(&cfg.s3, ObjectKind::Capture, env.clone())?;
captures.ensure_bucket().await?; captures.apply_lifecycle(&cfg.retention).await?;
trait ObjectStoreExt: ObjectStore { put_with(PutOptions{expected, ..}), put_stream,
    get_stream (verifying), head, delete, list (keyset by digest), set_legal_hold, legal_hold,
    health, apply_retention, retention_drift, remove_delete_rules,
    versions(sha) -> Vec<ObjectVersion>, purge_versions(sha) -> u64 }   // default bodies

// Actor state
let actors = PgActorStateStore::from_state_store(&state);
trait CasActorStateStore: ActorStateStore { get_entry, compare_and_set, compare_and_delete,
    keys_after(namespace, after: Option<&str>, limit), scan_after(after, limit), purge_expired,
    limits }

// Retention / privacy jobs (each returns a serialisable report, audits, is re-runnable)
let jobs = Jobs { events: events.as_ref(), state: &state,
                  objects: Buckets::new().with(ObjectKind::Capture, &captures).keyed(&actors),
                  policy: &cfg.retention, actor: "system:retention" };
jobs.expire_credentials().await?; jobs.downsample(2).await?; jobs.expire_captures().await?;
// The same, one step at a time, for a caller that locks and waits between steps:
for day in jobs.expired_days(class).await? {
    if let Some(step) = jobs.plan_expired_day(class, day).await? {
        jobs.send_day_delete(&step).await?;      // does not wait
        while events.pending_deletes().await? > 0 { /* wait, or events.cancel_deletes() */ }
        jobs.gone_of(&step).await?;              // how many went
    }
}
jobs.expire_credential_rows(&mut walk).await?;
jobs.expire_captures_step(&mut walk, count_only, Some(&gate)).await?;
jobs.case_references().await?;                   // every event reference of every protected case
jobs.protect_case(case_id).await?;               // spared by deletes already under way
jobs.alert_sessions(alert_id).await?;            // {sessions, total, complete}
// Rules of stores that exist already (EventStore, ObjectStoreExt)
events.remove_delete_rules(limit).await?;        // and waits for the merges they started
events.apply_retention(&policy).await?;          // moves between tiers only
events.retention_drift(&policy).await?;          // [] when the tables read as that
captures.remove_delete_rules(&policy).await?;    // the capture expiry rule of older versions
captures.apply_retention(&policy).await?;        // the bucket's lifecycle rules
captures.retention_drift(&policy).await?;        // [] when the bucket reads as that
jobs.erase_source(request_id).await?; jobs.set_case_legal_hold(case_id, true).await?;
redact_addresses(text, &network);          // Some(text with `[erased]`) / None
names_network(&network, text);             // bool: the text as a whole
redact_json(&mut value, &network);         // bool: whether anything changed
in_network(&network, ip);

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
  through the `ADD COLUMN IF NOT EXISTS` statements of `ensure_schema` or the init SQL. Each
  has a `DEFAULT` that reads the value out of `event_json`, so a row written before the
  columns existed reads its SYN too. Columns an earlier build created without the default get
  it from `ensure_schema`, which first drops what they store (a background mutation; a merge
  since may have written null for older rows), so every value is read from the document again. `events::pivot` holds a `SynFingerprint` (what a sender's stack
  chooses: option layout, window, MSS, initial TTL, don't-fragment, quirks, not what differs
  from packet to packet), its filter, and the queries for the events and the sources that
  share it.
- **Session lists** (`EventStore::session_list`) come from `_session_daily`: one row per
  session, decoy and source, summed over the days of the range (the range selects whole days),
  filtered by session, decoy, source network, least activity and last activity, in five orders,
  either way, with keyset pages (`SessionCursor`). Both stores answer alike. `rsh-api` does
  not call it yet: it has its own path over the roll-up.
- **`ReplacingMergeTree` ordered by `(timestamp, store_event_key)`.** The event key is
  `event.id`, or `h:` + the SHA-256 of the document when the event has no id. A re-delivered
  event collapses on merge and reads as one row with `FINAL`. Every query is time-bounded, so a
  time-first key prunes partitions and granules, and "newest first" pages and the live feed
  read in order.
- **Daily partitions** (`toDate(timestamp)`). Retention deletes and tier moves work by the day, an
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
- **No table deletes by itself.** There is no delete TTL, on the events table or on the
  roll-ups. The only TTL rule is the optional move to a cold volume (it needs a storage policy),
  which `apply_retention` sets and `retention_drift` reads back (`system.tables`, the TTL clause
  parsed, since column comments may hold the word). `retention_drift` names a delete rule found
  on any table. The age limits are carried out by the caller, with statements.
- **Removing the rules of an older version** (`remove_delete_rules`, also the first thing
  `apply_retention` does). It sets each table's TTL to its moves alone, without recalculating
  parts, then waits until `system.merges` shows no merge of the events table that could still
  delete: none started for a TTL, and none that already ran when the rule went away. The wait is
  bounded by the caller; past it the answer is `Unavailable`. A row in `rsh_schema_version`
  (`<table>.delete_rules`) says the wait is over, so that a process that died in between leaves
  the next one to wait. This is the only place where TTL is handled.
- **References are a table** (`<table>_refs`: scope, kind, value, server time). A delete that
  carries a `Spare` has `NOT IN (SELECT value FROM <table>_refs ..)` for the four ways an event
  is named (event id, store key, session, file digest). The server evaluates it when the
  mutation runs, not when it was sent. Scopes: `retention`, `preview` (never read by a delete
  under way), one per erasure request, and `protected`: what `add_protected` wrote, which every
  delete whose mark is older spares. Sets go in request bodies, so their size is not limited by
  URL or form fields. A set may also be written in parts (`open_references`,
  `append_references`, `seal_references`): the jobs page a case's items, alerts and alert
  details, and write a set of more than 50,000 references this way instead of holding it in
  memory. A new set is written before the old one is removed. Entries of
  `protected` are removed after 24 hours. The table is created before every use, so one that
  was dropped is back at once, empty; a delete sent before the drop then takes nothing.
- **A delete takes nothing unless its set is whole.** A set ends with a seal, a row with its
  size. The condition of a delete names the set written last when it was sent, and each of its
  looks at the table fails the statement (`throwIf`) unless that look finds all of the set. So
  an emptied or partly emptied table stops the delete instead of letting it take everything.
  A failed mutation stays unfinished: `delete_refusal` says so, and whoever waits stops it. A
  statement is not sent at all when there is no seal, and counts fail the same way. Rows of
  `protected` lost on their own are not noticed: they only cover a delete already on its way
  when a case was recorded.
- **A delete is one mutation on one day partition** (`ALTER TABLE .. DELETE IN PARTITION ID`,
  `mutations_sync = 0`). `pending_deletes` counts what can still remove a row of the events
  table, whoever sent it: the delete statements the server still works on, which have
  registered nothing yet (`system.processes`), else the unfinished delete mutations
  (`system.mutations`), else the mutation tasks still running on the table (`system.merges`),
  read in that order. `cancel_deletes`
  kills the mutations (`KILL MUTATION .. SYNC`). A killed one leaves `system.mutations` at once,
  while a running task of it goes on and commits, so whoever needs the rows waits for zero.
  Zero is two looks 100 ms apart: the pause is for a part given to a delete whose task is not
  listed yet. That holds only where a delete is chosen when a thread is free to start it:
  `delete_preconditions` reads `background_pool_size`, the task slots
  (`system.metrics`), `number_of_free_entries_in_pool_to_execute_mutation` (the server's, or
  the table's own) and refuses a server with more task slots than threads where the setting
  does not keep them below the thread count. With the default ratio of 2 slots a thread, the
  setting must be above `background_pool_size`: the default, 20, covers up to 19 threads. Rows
  already removed stay removed.
- **Grants of the ClickHouse user** (on its database `<db>`):
  `SELECT, INSERT, ALTER, CREATE TABLE, CREATE VIEW ON <db>.*`, `SELECT ON system.mutations`,
  `system.merges`, `system.processes`, `system.server_settings`,
  `system.merge_tree_settings` and `system.metrics`. `ALTER` covers the deletes, the TTL changes and `KILL MUTATION`.
  `SYSTEM TTL MERGES` is no longer used. The test `retention_grants` runs the whole flow with
  exactly these.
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
  version and delete marker, 1 000 a request (a multi-object delete), and lists again until
  none is left (refused under a legal hold; a version still under object-lock retention fails
  the call, never bypassed). One call of `versions` lists at most 10 000 (`with_versions_per_listing` lowers
  that, and with it what one round of a purge holds).
- **Lifecycle rules** come from `RetentionPolicy`: abort incomplete uploads, expire staging,
  expire non-current versions, and an optional storage-class transition. No rule expires a
  stored object for its age: captures are deleted by the job, which checks flags, cases and
  holds. `remove_delete_rules` rewrites the configuration of a bucket that still has the
  capture expiry rule of an older version (`rsh-captures-expirable`); `PutOptions::expirable`
  is ignored and no object is tagged. `retention_drift` reports every enabled rule that is not exactly one of these,
  including what the crate never writes (an expiry at a date, a transition of old versions, a
  size filter, a second action added to one of its rules). A disabled rule is ignored unless it
  is one of ours, which is then reported as not in place.

### Miss records

`state::misses` keeps the console's misses (requests a decoy's profile could not answer) as
rsh-api documents, in the `settings` table, so no migration is needed. One record (`miss`) per
profile version and request shape, and its counters (`miss_tally`). The counters are apart so
that counting never moves the revision of the record, which analysts write against.

A sighting is counted once: its mark is inserted in the same transaction as the counts, in a
collection per day. So redelivery and two writers count one event once. A concurrent write is
a conflict and the transaction is read and built again. Every transaction takes its rows in
one order (table, row id), so writers that meet the same rows wait and do not deadlock. New
shapes are bounded per profile version, per source (an IPv4 address or an IPv6 /64) and hour,
and in all; what is over a bound is counted in one record per
profile version and bound, which opens again if it was closed. The example of a record
gives way to a newer one once it is older than `example_retention_days` (default: the
captures' retention), so that nobody is offered a replay of bytes that are gone.
`purge_miss_marks` removes old source counters, then marks older than
`seen_retention_days` (3). Records themselves are never purged.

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
- One rule for every delete, in the `jobs` module header: older than the stored period, and
  referred to by no case that is open, on legal hold or inside its legal period. A closed case
  is inside it until `retain_until`, or with none set until `closed_at` + `case_legal_days`
  (default 365, set by the project owner). A case refers to its items
  (event ids, content keys, sessions, file digests, alerts, token trips through their evidence)
  and to the alerts that name it in `alerts.case_id` or `alert_details.case_id`, with every
  session of all those alerts. `expiry_preview` counts what the jobs would delete now.
- **All sessions of an alert** (`Jobs::alert_sessions`). An alert lists a bounded number of
  them (`sessions_total`, `sessions_cut`; a list of 32 or more written before these fields is
  taken as cut). When the grouping of its `dedup_key` is a source address, a decoy or both,
  the others are read from the events between the first and last occurrence: possibly more than
  the alert's own, never fewer, up to 100,000. With any other grouping only the listed ones are
  known, and `complete` is false.
- Sessions, visits, findings, source links and alerts rows have no period and are not expired;
  the audit log is never deleted.
- Captures are deleted after `captures_days` unless flagged, under a legal hold (state flag
  or object lock), referenced by any case, however old (digest, object, session, or a session of
  an alert of the case) or above `low` severity. `set_case_legal_hold` marks the objects of a
  held case (state flag and object lock).
  A capture that cannot be deleted is counted and named in the report (`failed`, `failures`)
  and the walk goes on; five deletes in a row that do not answer end it.
- **Recordings** (`jobs/recordings.rs`, migration 0007). `register_recording` writes a
  `recordings` row from a session's last event; a redelivery writes nothing. A listing step
  reads the manifest (bounded, digest checked, through the caller's `ManifestReader`) and
  writes `recording_objects`. Expiry removes a listed recording past `captures_days` unless a
  case refers to its session, the caller says it is followed, one of its files is flagged or
  held, or an alert above low severity names it (alerts are read however long after the
  session they were raised). Of what it names, an object goes only when no other recording,
  stored-file record or case names it and the caller does not keep it. A stored-file record of
  the artifacts or samples kind keeps the recording's copy unless that bucket has the bytes
  too: where it has not, the copy is kept for good.
  - All objects of a recording are decided before the first is deleted: one that has to wait
    leaves the recording whole. Objects go first and rows after, so a crash leaves work to
    redo. The audit record of a removed recording is in the same change set as its purge; what
    went before an error or a stop has its own (`retention.recordings.objects_removed`). A step
    handles at most 1,000 objects (`OBJECTS_PER_STEP`) and asks the gate before each, those
    that stay included, so a protection waits for one step at most.
  - **Rows built from session rows.** `sessions.capture_sha256` holds the manifest digest, also
    as written by workers that register nothing. Before anything is deleted, missing rows are
    added from it for the sessions of every case (held or not), those the caller follows, and
    those above low severity seen since 7 days before registration began (what an older one
    recorded was written before that, and nothing that old is removed). A hold or another
    change of a case does the same for its sessions. A session older than that is registered
    only if its manifest is still there.
  - **Unknown recordings.** A session whose row counts connections or files but has no digest,
    and no `recordings` row: the files its row names are kept, the pass names it, and a hold of
    its case is answered as not covered (`LegalHoldReport::recordings_unknown`,
    `recordings_uncovered`, at most 10 sessions named). A session that runs, and started less
    than 6 days ago, is not counted there: nothing offered to the store in 7 days is deleted,
    and its last event registers it. Its objects get no object lock then; hold the case again
    once it is over where the bucket has one. Being told is all a hold can do there:
    of an unknown or unreadable recording only the files its session row names (and, unreadable,
    the digests its bytes showed) are kept; other bytes it shares with an expiring recording,
    a request body say, go with that one. **What stays unknown**: a session with
    no session row, or whose row shows neither digest, file nor counted connection, is taken to
    have no recording beyond the registered ones; and a session of low severity, outside every
    case and not followed, that was never registered protects nothing it shares with a
    recording that expires.
  - Nothing is deleted while a recording more than a day old is not listed, or one added from a
    session row, whatever its age. After 7 days it is `unreadable`; every digest its bytes
    show is recorded, so nothing it may hold goes.
  - **Farm nodes of an earlier version** skip an upload without marking it (next point). The
    last event of a node built with this crate says `rshoney.capture.marks_reoffers`; while a
    recording of the last 7 days was registered from a last event without it, no object is
    deleted (`unmarked` in the report). This only sees nodes whose events reach an upgraded
    worker: upgrade every farm node and worker first, then turn `apply` on.
  - An object written before registration began, or written or offered again less than 7 days
    ago, stays. The S3 and memory stores mark an upload they skip
    (`ObjectStoreExt::seen_again`; in S3 a `<object key>.seen` key, so that the farm's
    `sha256/*` right covers it, and no listing reads it as an object). The mark is written at
    most once a day for an object. If the store refuses it, the upload writes the object
    again, which renews its date. `purge_versions` removes the mark with its object. On a
    versioned or object-locked bucket each new mark adds a version, which `rsh-noncurrent`
    expires once `apply` has set the lifecycle rules. The mark is looked at again right before
    the delete. An upload of the same bytes that marks and looks between that look and the
    delete believes them stored: that window, one request long, is left. So is a session that
    stays open, or whose events wait in the workers, more than 7 days after it uploaded.
  - `set_case_legal_hold` registers, lists and locks the recordings of a case's sessions and
    says how many are not listed, unreadable or unknown. A release asks only what other held
    cases still need, and in both directions a bucket without object lock is asked once. With
    object lock each object takes several requests, so a case whose recordings name some
    thousands of objects may not fit in an API request (30 s by default): the rows still
    protect them, and the hold or the release is asked again with a longer limit
    (`RSH_API_REQUEST_TIMEOUT_SECS`). A release that does not finish leaves the case held.
  - `erase_source` removes the source's recordings, those of held cases apart. It first adds
    rows from session rows as above; a recording with no row is not found (a session of low
    severity that was never registered keeps what it recorded). `count_unnamed_step` counts
    objects that no row names; they are never deleted.
  - Not covered: a manifest that never arrives names nothing; bodies the recorder stores after
    sealing the manifest are unnamed; an alert whose list was cut and that is not grouped by
    source or decoy holds only its listed sessions; more than 500,000 sessions named by alerts
    above low severity, and nothing is deleted. Rows of kept recordings are looked at again
    daily.
  - A capture with an `objects` row of kind `capture` is still expired by the older job below;
    no component writes such a row.
- A delete of events that another caller stops (`cancel_deletes`) fails for whoever waits for
  it: ClickHouse answers a killed synchronous mutation with HTTP 500 (tried on 26.8), so an
  erasure interrupted that way is not completed: its request is left `failed`, with the reason
  in its report, and its set of references is dropped.
- **No product code calls `erase_source` today.** The job and its tests are here; no route,
  scheduled job or command line runs an erasure request.
- Erasure deletes events whose source falls in the network, the `_source_daily` and
  `_session_daily` rows of the network (by address range in ClickHouse, else by the
  addresses found), objects (every version), records and honeytoken trips, the pipeline and
  intake rows (sessions, visits, findings, source and actor links, credential records,
  enrichment updates, quarantines). It spares the evidence of cases on legal hold only (an
  open case is no reason to refuse an erasure): event ids, content keys (`h:…`), sessions (those
  of attached alerts included) and objects. Alert rows, alert details and their history
  snapshots are rewritten with the addresses replaced by `[erased]` (`ERASED`). Keys of JSON
  objects are redacted as their values are. Rows are found by parts every notation of a known
  address has (any `%`, for encoded characters), then matched exactly. A run stops after a
  bounded number of rows and reports `more` with the place it reached
  (`ErasureReport.resume`), where the next run of the request goes on; the request is
  completed only when nothing is left. That place covers the passes over `sessions`,
  `visits`, `findings`, `credential_records`, `enrichment_updates` and the documents
  (`RowPosition`, `PassPosition`): rows a legal hold keeps are passed once, however many there
  are, and counted over all the runs (`sessions_held` and the like). Objects and honeytoken
  trips are still listed whole, so a network with more of them than one run takes (100,000)
  ends in an error.
- **Notations** (`jobs/notation.rs`, public `redact_addresses`, `names_network`,
  `redact_json`). Text is matched after undoing up to two rounds of percent-encoding and after
  reading "defanged" dots (`203[.]0..`) and dots escaped as in a regular expression
  (`203\.0\.113\.5`) as dots. Found: IPv4 as four decimals, also zero-padded (read both as
  decimal and as octal), IPv6, several addresses joined by colons (`ip:port:ip:port`), an IPv6
  address behind a label that reads as hexadecimal (`source:…`), `inet_aton` forms
  (hexadecimal, octal, two or three parts, one number), and an IPv4 address inside an IPv6 one
  (compatible, translated, NAT64, 6to4, Teredo, ISATAP: the whole address goes; a dotted tail
  under any other prefix goes alone). A single number or a short form counts only when the
  network is a /24 or longer, a short form of plain decimals only when its last number is above
  255 (version strings and numbers are common). `names_network` reads a whole value, and reads a
  zero-padded address as decimal when that is a valid address. Not read: an IPv4 address in
  hexadecimal groups under an ordinary IPv6 prefix (`2001:db8::cb00:7105`), reverse-DNS names
  and host names made of the numbers (`203-0-113-5.example.net`), bare hexadecimal
  (`cb007105`), numbers separated by spaces or commas, a number glued to other characters
  (`ip_3405803781`), an address inside a longer chain of dotted numbers (`203.0.113.5.80`, the
  port as `tcpdump` writes it, or `203.0.113.5.1.2`), an IPv6 address without brackets with a
  short port joined to it (`2001:db8::5:22` reads as one longer address), Unicode digits,
  base64 and other encodings, addresses written as JSON numbers.
- **Documents** (`jobs/documents.rs`). After the alerts, erasure reads the tables of
  `cases`, `case_items`, `approvals`, `actors`, `campaigns`, `decoy_links`, `honeytokens`,
  `suppression_rules`, `saved_searches`, `published_indicators`, `integrations`,
  `actor_links`, `honeytoken_trips`, `personas`, `profile_versions` and `settings` (rsh-api's
  cases, reports, rules and the like). Rewritten, history snapshots included: the text fields
  of the typed rows and, in a JSON document, the strings under a key that holds prose (`text`,
  `note`, `description`, `title`, `detail`, `comment`, `reason`…). Everything else that names
  the network is **listed** in the report (`documents_listed`: table, row, field and why, never
  the address): what a program reads or may (an address alone, a query, a matcher, a string
  under any other key, a key), a detection rule or rule draft with all its text (an object
  holding `when`, `conditions`, `sequence`, `threshold` or `absence`), what a case under legal
  hold keeps (its own rows, documents that name it, approvals about it), what a digest beside
  it covers (`change` beside `change_digest`), soft-deleted
  rows, and a report's rendered files (textual ones of at most 16 MiB are read; others are
  listed as not read, as are the files past the 64th of one document). At most 1,000 places are
  kept in the report (never more in memory) and 64 of one row; `documents_listed_total` counts
  the rest. A field path longer than 256 bytes is cut after a whole step (`value/outer/…`).
  The list is added to while the request goes on; running a completed request again starts it
  anew. The audit record of a run (`erasure.execute`) holds its counts, not the list, which
  stays in the request. Counts are in `documents_rewritten` and `document_history_rewritten`.
  History snapshots are rewritten in full, also where the row itself keeps a value. Nothing
  else acts on the list yet.
- **Keyed documents** (`jobs/keyed.rs`): table `actor_state`, where the pipeline keeps a JSON
  document of every session, visit, finding, honeytoken trip, credential record, enrichment,
  link and alert (`rsh-workers/<kind>/<shard>`; the pipeline's retention is 400 days,
  credentials 90) beside the platform's own documents. The pass runs when the job is given the
  store (`Buckets::keyed`; `ErasureReport.keyed_searched` says it did). It walks every
  unexpired entry (`CasActorStateStore::scan_after`) after dropping the expired ones. A record
  whose every source address is in the network is **removed** (session, visit, finding, trip,
  enrichment, credential and refused event), unless a case under legal hold names one of its
  sessions: then it is kept and listed. Links with an end in the network are removed, under a
  legal hold too. Alert records are
  **rewritten** in their texts, every field and type kept. Everything else that names the
  network is **listed** (table `actor_state`, the address redacted from the identifier):
  records of other sources that mention it, working state a program reads, the platform's
  documents, values that are not JSON. Compressed or encoded contents of a value are not read.
  Counts are `keyed_deleted`, `keyed_rewritten` and `keyed_held`, each page with changes has
  an `actor_state.erase` audit record, and the pass goes on across runs like the others.
- **The outbox.** Queued messages, delivered or not, that name the network are rewritten in key
  and payload (`StateStore::rewrite_outbox`; `outbox_rewritten` counts them).
- **Not looked at** by an erasure: the audit log (append-only and chained), events and pipeline
  rows of other sources that mention the address, the other tables of the state store (users,
  sensors, decoys, vulnerability packs, feeds, API keys, desired-state documents, quarantine
  details, the requests to erase themselves), files outside the state store other than those a
  document names, and, when the job is not given the keyed-document store, the whole of
  `actor_state` (`keyed_searched` false).

## Verified against real systems (in throwaway containers, same images as compose.yaml)
- **ClickHouse 26.8.**
  - The init SQL applies twice.
  - Schema, health, and wrong credentials → `Forbidden`.
  - `retention_changes` and `retention_read_back`: no table ever gets a delete rule, through
    applies and changed periods; a delete rule set by hand on the events or on a roll-up table
    is reported as drift and removed; a refused move changes nothing.
  - `retention_holds_and_migrations`: tables with delete rules and dated parts, merges stopped,
    then started after `ensure_schema`: no row goes. `remove_delete_rules` does the same for a
    roll-up without a migration.
  - `retention_running_merge`: a merge that runs under a delete rule when the rule is removed
    is waited for; with too little time the answer is `Unavailable`.
  - `retention_delete_steps`: 20,000 references; a delete left pending (merges stopped) spares
    what `add_protected` wrote after it was sent; a delete killed before it started removes
    nothing; a preview set does not change what a pending delete reads; an erasure spares its
    own set.
  - A delete killed while it rewrites a part commits it some hundred milliseconds later. rsh-api
    checks with `clickhouse_commits_nothing_after_a_protection_has_killed_a_running_delete`
    that nothing commits once a protection has answered.
  - `retention_grants`: a user with only the grants listed above runs the whole flow.
  - A table without the client SYN columns gains them, with their defaults, without losing a
    row, also on a second run and after parts are merged; old rows with a SYN in their
    document read and filter it, those without (and one with a broken document) read null.
    Columns added bare, with a merge since, read their values after `ensure_schema`, which
    clears them once.
  - What was protected long ago is dropped when the retention pass writes its set in parts.
  - A set asked what it names (`values_of_a_set`): more values than one query takes, its values
    paged in byte order, hostile ones included, the same as the double; after one row is
    removed it answers neither.
  - 1,000,010 references written in 20 parts and sealed, counted and deleted against; with a
    part removed afterwards the delete takes nothing. Two runs on a development machine:
    written in 5 to 7 s, counted in 0.4 to 0.9 s, deleted in 1.1 to 1.6 s, the largest query
    reading the set used 275 MiB of server memory (the mutation's own memory was not
    measured).
  - Session lists, identical to the double: the five orders in both directions, paged to
    the end, with source and activity filters, over the differential data set.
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
    console queries 4–46 ms, and no failed background merge. Run again on a heavily loaded
    machine: 5.4k events/s, queries 15–156 ms, 5 merges and none failed.
- **PostgreSQL 18.7.**
  - The init SQL applies twice and the migrator recognises it.
  - Migrations from empty, run twice; a database at migration 4 gains the three indexes of
    migration 5. (That the planner uses them was not looked at: no measurements.)
  - Checksum-mismatch and unknown-version detection.
  - State and actor-state conformance, the keyed-document cursor (`keys_after`: byte order,
    expired keys), the walk of the whole store (`scan_after`: every entry once at page sizes 1,
    3 and 1,000, expired ones not) and the port's revision methods included.
  - Sorted-query conformance, identical to the double: Unicode folding (É, final sigma),
    literal glob metacharacters, quote, comment, separator and dollar-quote sequences as
    data, ranked, inet, array and case-insensitive orders, nulls last, every page size from 1
    to 3, and aggregates.
  - Audit permissions (`rsh_app` gets 42501, the owner is blocked by the trigger).
  - The recording jobs as `rsh_app`: register twice, list, preview, expire with a shared
    object and a late high alert (the object store is the double).
  - Concurrent updates: one winner, nine `Conflict`.
  - Miss records (`miss_records`): the same suite as on the double, four concurrent writers
    included.
  - An erasure request run as `rsh_app` (`erasure_documents`): the address is rewritten in a
    case (history included), a note, a rule, an API document and a queued message, the held
    case is left and listed with the values, a stored alert rule comes out as it went in, and
    the audit chain verifies. A second request listing more than 1,400 places, one under a
    field name of 70,000 bytes, completes with one audit record, and removes and rewrites
    keyed documents of the same database.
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
    marker, over several listings (the suite lowers the listing size to 10; once with the
    default 10 000 and `RSH_STORE_S3_FULL_PURGE=1`: 10 006 versions removed in 62 s on a
    loaded development machine, after 36 minutes spent writing them), and refuses under a
    legal hold or a governance retention, also inside a multi-object delete.
  - Hash mismatch detected after tampering behind the store's back (single and multipart
    objects).
  - A capture offered again is marked (single and multipart, plain and object-lock bucket);
    marks are not listed as objects and go with their object.
  - Lifecycle applies and reads back (`retention_drift` reports a changed policy and is empty
    again once applied).
  - Wrong secret → `Forbidden`.

Not verified: AWS S3 itself (SSE-KMS, object-lock compliance mode, lifecycle transitions),
ClickHouse cold-volume moves (they need a storage policy). A replicated or sharded ClickHouse:
`system.processes`, `system.mutations` and `system.merges` are read on the server that answers
only. A statement still on its way to the server is in none of them. The 100 ms between the two
looks of `pending_deletes` was not tried against a task held back between being chosen and
being listed. The pool condition of `delete_preconditions` comes from how ClickHouse 26.8 picks
a mutation; by hand, a pool of 24 threads with the setting at 20 and all threads busy lost rows
45 s after "none" in 4 of 5 rounds, and 24 did not in 5. The exact boundary was not measured. An
`OPTIMIZE .. FINAL` typed by hand over several partitions while the rules are being removed
might carry the old rules into the parts it has not reached yet: not tried.

## Known gaps
- The ClickHouse test container is capped at 1 GB and uses a test-only memory ratio override
  (`tests/fixtures/clickhouse-test-memory.xml`). Production ClickHouse should have at least
  2 GB. ClickHouse 26 lowers its hard limit as resident memory grows
  (`memory_worker_dynamic_hard_limit`). After the nine functional steps the limit stood at
  about 500 MiB, just above the memory held in the allocator, and dropping their tables did not
  raise it. That is why the load step runs on its own server. A long-running 1 GB node may hit
  the same ceiling, so this needs watching under real traffic.
- Erasure rewrites addresses by text match (the addresses found, plus the subject
  network's when it has at most 4096). For a larger network every alert, alert detail, source
  link and actor link is read once (in runs of bounded size). The notations listed above as
  not read stay. Text rows the probes list but do not change count towards a run's row limit.
  A row written behind a run's cursor while the request is being carried out is not read again
  by it. The document pass reads its tables whole (in pages); no index narrows it. It knows a
  rule by the keys it holds: a program's text under an unknown key is listed, not rewritten,
  but a prose key inside one (a `title` a program compares) is rewritten.
- An erasure does not hold a large reference set in the job: event ids, content keys,
  sessions and digests are written to the store as they are read (the sessions of one alert, at
  most 100,000, at a time) and the passes ask the stored set (`EventStore::referenced`,
  `referenced_page`; both fail when the set is not whole). ClickHouse still builds the set in
  memory when a count or a delete reads it: about 275 MiB for a million event ids in the one
  measurement above, so size the server for the largest cases. The expiry, capture, preview
  and case-coverage passes still collect the sessions and digests of cases in the job's memory.
- The keyed-document pass reads the whole of `actor_state`; no index narrows it. It takes the
  pipeline's envelope and record shapes from the writer's code (`rsh-workers`), and takes a
  record of a kind it removes for one of the source only when every source address in it is in
  the network. A record the pipeline cut to fit holds only its digest and is left alone.
  Records that name the source only by the identifier of an erased session (link ends are
  `session:<id>` with the pipeline's default `source_unit`) stay and are not listed.
- The memory double cannot delete a roll-up network without enumerating it (at most 4096
  addresses); larger networks fall back to the addresses found in the events.
- `session_list` is not used by the console yet: it reads the PostgreSQL `sessions` rows
  (one per session) for details and lists. A session spanning midnight has one row per day in
  the roll-up; the query merges them.
- The generated init SQL in `deploy/dev/init/` covers migration 0007, the roll-ups, the
  references table and the SYN columns with their defaults (`RSH_UPDATE_SQL=1 cargo test
  --test ddl_fresh`); regenerate it after any new migration.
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
  versions); erasure uses `purge_versions`.
