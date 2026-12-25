# rsh-api — control-plane API

The HTTP API behind the console, the command line, automation and the nodes' desired-state
pull (docs/05). Nothing is console-only. Authorization, audit and input handling are the core.

Status: all 19 modules are implemented (284 operations, no contract-only operation). The
service runs on real storage through `rsh-store`: PostgreSQL (state and the hash-chained audit
log), ClickHouse (events and sessions) and S3 (objects). Every module suite runs on both the
in-memory ports and the `rsh-store` adapters. What the shipped binary has no adapter for answers
`not_configured`, never a success (below). See [`MODULES.md`](MODULES.md) for how a module is
built.

## Layout

| Path | What |
|---|---|
| `src/app.rs` | `ApiBuilder` (ports, repositories backend), `App`, `Registrar`, the per-operation middleware, `Ctx` (`audit`, `audit_write`, `flush_audit`) and the validating extractors |
| `src/http.rs`, `src/server.rs` | Edge layer (request ids, limits, security headers; a handler's own CSP is kept), `serve()` with graceful shutdown |
| `src/auth/` | OIDC resource server, API keys (`rshk_`), node credentials (`rshn_`) |
| `src/authz/` | The docs/05 §4 matrix as data, named grants, two-person approvals (`approvals.rs`) |
| `src/audit.rs` | `AuditLog` port (`transactional()`, `append_many`), `MemoryAuditLog`, the task-local `AuditUnit` |
| `src/list/` | Filter grammar, field catalogs, evaluation (enumerations sort in declared order), export, cursors |
| `src/contract/` | Operation registry, OpenAPI 3.1 rendering; the builder refuses two types under one schema name |
| `src/store.rs` | `Repository<V>` port and `MemoryRepository` |
| `src/backend/` | The `rsh-store` adapters (below) |
| `src/deploy.rs`, `src/main.rs` | Deployment configuration and the binary |
| `src/inventory.rs` | What stands behind each port, and what a server without an adapter answers |
| `src/secrets.rs` | The key-file `SecretBox` |
| `src/outbound/` | Webhooks and notifications over `rsh-publish`'s delivery engine |
| `src/ids.rs` | Identifier kinds the API owns (`apv_`, `vck_`, `ash_`, `djb_`, `nvd_`, `aop_`…) |
| `src/modules/<name>/` | One directory per module |
| `schemas/openapi.json` (repo root) | Generated contract; `RSH_UPDATE_SCHEMAS=1 cargo test --test it contract::` regenerates it |

## Storage adapters (`src/backend/`)

`StoreBackend::new(state, events, query_limits, buckets, env, limits)` (or `::memory(env)` on
`rsh-store`'s in-memory doubles) and `backend.install(ApiBuilder)` wire everything:

| Adapter | Over | Notes |
|---|---|---|
| `DocRepository<V>` (`docs.rs`) | `StateStore` | Every module repository. Records are settings rows `api/<collection>/<key>` holding the API's JSON; revisions are the store's row revisions (ETags). A write and the audit records staged by `Ctx::audit_write` commit in one `ChangeSet`. |
| Projections (`projections.rs`) | `api_keys`, `named_grants`, `approvals` | Typed rows kept in step with the document (secrets as hashes only). |
| `StateAuditLog` (`audit.rs`) | `rsh-store`'s audit chain | One chain: the API's records and the store's own (`<table>.create`, shown as `system`). `verify()` runs `verify_audit`. A failing audit write fails the operation. |
| `EventSessionStore` (`sessions.rs`) | `EventStore` | Session detail and export, and the session search of the ClickHouse opt-in test. The list language is translated to the typed `Filter` (a superset), then evaluated exactly in memory; never SQL text. Bounded by `BackendLimits` and `QueryLimits`. |
| `SummarySessionStore` (`summaries.rs`) | `sessions` rows (+ `EventSessionStore` for transactions) | The installed `SessionStore`: the pipeline's verdicts (severity, stage, actor, vulns) live on the row. Filters, sort, cursor and limit pushed down (`query_rows`). |
| `AlertRepository` (`alerts.rs`) | `alerts` + `alert_details` | `Repository<Alert>`; acknowledge, assign, link to a case and close write the console's fields on the same rows under the row revision (`If-Match`); the pipeline's fields are never written by the API and the console's never by the pipeline. W1/W3 fields read-only. |
| `StoreClusterPort` (`actors.rs`) | `actors`, `actor_links`, `campaigns`, `sessions`; documents `actor_overlay`, `actor_operation` | Actors and campaigns, pushed down. Names and notes (and their undo) are analyst operations kept by the API (`with_analyst_log`: overlay per actor, operation log, the in-memory port's undo rules); merge, split and pins are refused (`conflict`): only the workers' clustering engine re-partitions. Campaign products, tools and techniques come from the recent sessions of its first 20 members. |
| `StoreExploitStats` (`exploits.rs`) | `findings` (stage `attribute`, kind `exploit_attempt`), `sessions` | Per vulnerability: sessions, sources, daily volume, furthest stages, variants (by contribution set), techniques, tools, references, actors, top sources. At most 20 000 findings. |
| `StoreNoveltyQueue` (`novelty.rs`) | `findings` (stage `novelty`), `sessions`; documents `novelty_triage` | The novelty queue: the engine's candidates, scores and terms; triage, verdicts and suppression kept as documents (a later re-raise reopens). |
| `StorePatternStore`, `FindingsDirectoryIndex`, `StoreHoneyCredentials` (`credintel.rs`) | `findings` (stage `credentials`) | Spraying and stuffing patterns, directory matches and honey-credential uses, as rsh-credintel reported them. |
| `StorePipelineFeeds` (`feeds.rs`) | `feeds`, `published_indicators` | The publish stage's feeds and entries, listed beside the API's own (`origin: pipeline`, read-only). |
| `EventCredentialStore` (`credentials.rs`) | `EventStore`, dataset `rshoney.credential` | Credential attempts (keyed hashes only; clear text never leaves the events). Ids derived from the event time and id. At most 30 days without a range, 10 000 candidates. |
| `StoreArtifactCatalog` (`artifacts.rs`) | `objects` (kind artifact), `findings` (`malware_analysis`), `sessions`, events (names and channels), the artifacts bucket | Artifacts, analysis, sightings, whether the sample is held. A list counts sightings as the artifact's page does (at most 20 000 session rows) and reads file events from a day before the first sighting on. |
| `StoreTripStore` (`trips.rs`) | `honeytoken_trips` | Token trips, pushed down. `HoneytokenProjection` keeps the `honeytokens` row in step with the API's document (fingerprint only). |
| `StoreActivity`, `StoreSignals` (`overview.rs`) | `sessions`, `honeytoken_trips`, `alerts` | The overview's figures, each one `aggregate_rows` query (count, distinct, top 1000); no row is read into the API. Decoy health and fidelity answer "unknown". |
| `LiveTail` (`live.rs`) | `EventStore::tail` | Follows the events store (session column only, bounded batch and window) and publishes each touched session to the `LiveHub` and the live pins. The server runs `LiveTail::run`. |
| `BucketObjects`, `ObjectIndex`, `StoreObjectCatalog` (`objects.rs`) | S3 buckets (captures, artifacts, samples, profiles) and the `objects` table | The download rule (catalogued captures and samples never leave as files) holds on S3. |
| `StoreLab` (`lab.rs`) | documents (`lab_job` open jobs, `lab_done`, `lab_slot`, `lab_worker`, `lab_session`, `lab_score`, `lab_diff`), `misses`, the objects bucket | `FidelityLab`, `LabReplayQueue` and `LabEvidence`: the lab's job queue, worked by `rsh-lab serve`. |
| `ReadinessProbe` | every store's `health()` | `/readyz` lists `state_store`, `events_store`, `objects_*`. |

`backend.install_engines(builder)` (the binary calls it after `install`; the test suites do not)
adds the library engines over the same stores: the queued back-tests
(`modules::detection::backtest`), the evidence packager of cases
(`modules::cases::archive::StoreEvidencePackager`), `rsh-malware`'s archive writer
(`modules::artifacts::malware::MalwareArchiveBuilder`, AES-256 by default, samples from the
artifacts bucket through `BucketSampleVault`), `rsh-publish`'s disclosure packager
(`modules::sharing::publish::PublishDisclosurePackager`: tar archive with manifest and custody in
the captures bucket, indexed by reference) and `modules::reports::render::StoredReportRenderer`
(output written to the captures bucket; `ReportOutput.sha256` is the object served, as an
attachment, by the audited `GET /api/v1/objects/{sha256}`). `backend.install_world_engine(builder,
catalog, policy)` makes `rsh-world` the world builder's checker and content queue
(`modules::world::engine::WorldEngine`: generation, refresh, freeze and check on a blocking
thread, one job at a time, at most 64 waiting; jobs and outputs as documents). Before a world is
frozen its honeytoken slots get values from the honeytoken minter, kept in the honeytoken store
with the decoys they are planted on (`modules::world` README, "Honeytokens of a world").

### What each module reads, and who writes it

| Module: read operations | Store entity | Written by |
|---|---|---|
| sessions: `searchSessions`, `getSession`, export | `sessions` rows; events (`EventStore`) for transactions | workers derived sink (`Session` → `sessions`); events sink |
| overview: `getOverview` | `sessions`, `honeytoken_trips`, `alerts` (aggregates) | derived sink (`Session`, `TokenTrip`, `Alert`) |
| fleet: `getFleetHealth` | hourly roll-up of the events; node kill-list reports (API documents) | events sink; nodes, when they pull the kill list |
| live: `streamSessions`, pins | events (`tail`) → `sessions` rows | events sink; derived sink |
| detection: `listAlerts`, `getAlert` (+ ack, assign, case, close) | `alerts`, `alert_details` | alert stage → derived sink (`Alert`); the API writes the console's fields only |
| actors: `listActors`, `getActor`, `listCampaigns`, `getCampaign` | `actors`, `actor_links`, `campaigns`, `sessions` | cluster stage → derived sink (`Finding` cluster) |
| exploits: `listExploits`, `getExploit` | `findings` (`attribute`/`exploit_attempt`), `sessions` | attribution stage → derived sink (`Finding`) |
| exploits: novelty queue and triage | `findings` (`novelty`), `sessions`; API documents (triage) | novelty stage → derived sink (`Finding`); API |
| credentials: `listCredentialAttempts`, `getCredentialAttempt` | events, dataset `rshoney.credential` | events sink (credential stage protects secrets first) |
| credentials: patterns, directory matches, honey credentials | `findings` (`credentials`) | credentials stage → derived sink (`Finding`) |
| credentials: `revealCredentialSecret` | events (sealed secret and `extra.credintel.record_id`) | credentials stage seals; the API opens with `[credentials] keys_file` |
| artifacts: `listArtifacts`, `getArtifact` | `objects`, `findings` (`malware_analysis`), `sessions`, artifacts bucket | derived sink (`Session` file digests, `Finding` malware); farm uploads |
| honeytokens: `listTokenTrips`, `getHoneytoken` | `honeytoken_trips`, `honeytokens` | derived sink (`TokenTrip`); API (`HoneytokenProjection`) |
| sharing: `listFeeds`, `listFeedEntries` | API documents, plus `feeds`/`published_indicators` (`origin: pipeline`) | API; publish stage → derived sink |
| cases: `listCaseEvidenceExports` | API documents (`evidence_export`) | API |
| assist: four reports and session search | `sessions` rows (as sessions) | derived sink |
| profiles: `listMisses`, `replayMiss`, `closeMiss` | API documents `miss` and `miss_tally` | derived sink (`Miss`: one record per request shape and profile version, and its counters); the API and the lab write decisions on the record |

A miss is read as its record with its counters (`profiles::counted::CountedMisses`): counting
changes only `miss_tally`, so the entity tag an analyst holds stays valid while the request keeps
arriving. Rules for what counts, limits and the closed case: rsh-workers README, "Miss records".

A kept request says how it was kept (`request.form`: `exact`, or `rebuilt` for HTTP/2 which has no
such bytes on the wire; `request.truncated`), and a miss says why it cannot be replayed
(`not_replayable`: `rebuilt`, `cut`, `not_kept`). Replaying one whose request holds a credential
(`request.access: "credential"`) also needs `credentials.cleartext` and is recorded as a reveal.
A server that applies retention removes, hourly, misses not seen for longer than the events are
kept (`events_total_days`), those being replayed excepted, after writing the audit record.

A campaign the clustering engine absorbed into another carries `merged_into` (the survivor's
identifier, followed through later merges) and reads as not ongoing. It is read from the tag
`merged_into:<survivor campaign name>` on the absorbed row, as for actors.

**API-owned entities** (written only by the API, stored as documents, see rsh-store's
"API-owned configuration" decision): rules and drafts, routes, maintenance windows,
suppressions, known scanners, cases and items, evidence exports, saved searches, pins, reports
and schedules, feeds, allow-list, disclosures, artifact shares, validity checks, decoys,
sensors, personas, profiles and versions, corpora, gate overrides, kill switches,
templates, twin pools, worlds, farm nodes, node credentials, API keys, grants, approvals,
webhooks, integrations, licences, retention, SSO, backups, honeytokens. Typed projections:
`api_keys`, `named_grants`, `approvals`, `honeytokens`, and (`backend/projected.rs`) `cases`
with `case_items`, `saved_searches`, `suppression_rules`, `integrations` (no secret value),
`personas`, `profile_versions`, `sensors`, `decoys`, `desired_state_documents`. A row whose
unique slot another row holds, or whose foreign key has no row yet (a decoy before its
persona), is skipped rather than failing the API write.

**Generic form.** Entities stored as documents (settings rows) rather than typed rows: every
collection except API keys, named grants and approvals. Some have no table in `rsh-store`
(allow-list entries, archive jobs, backups, campaign templates, corpora, detection jobs,
disclosures, rule drafts, evidence exports, gate overrides, kill switches, misses, node
credentials, placements, reports and schedules, retention and SSO settings, artifact shares,
validity checks, webhooks, world checks, farm nodes, known scanners, twin pools, worlds, alert
rules, licences, maintenance windows, notification routes, pins). API feeds have a table but
are not projected: `feeds` is the publish stage's table, served as the pipeline's feeds.

## The binary

```
rsh-api [--config FILE] [--check] [--migrate] [--dev-memory-stores] [--dev-api-key-file PATH] [--listen ADDR] [--print-signing-key] [--print-openapi]
```

The configuration comes from a TOML file (`--config` or `RSH_API_CONFIG`; at most 1 MiB, unknown
keys refused), then the environment, then flags. Variables: `RSH_API_LISTEN` (default
`127.0.0.1:8081`), `RSH_API_CORS_ORIGINS`, `RSH_API_HSTS`, `RSH_API_NEUTRAL_PUBLIC`,
`RSH_API_MAX_BODY_BYTES`,
`RSH_API_REQUEST_TIMEOUT_SECS`, `RSH_LOG_FORMAT`, `RSH_OIDC_ISSUER`, `RSH_OIDC_AUDIENCE`,
`RSH_OIDC_GROUPS_CLAIM`, `RSH_OIDC_ROLE_MAP`, `RSH_API_DEV_MEMORY_STORES`, and the store
variables of `deploy/dev/README.md` (`RSH_DATABASE_URL`, `RSH_CLICKHOUSE_URL`,
`RSH_CLICKHOUSE_DATABASE`, `RSH_CLICKHOUSE_USER`, `RSH_CLICKHOUSE_PASSWORD`, `RSH_S3_ENDPOINT`,
`RSH_S3_REGION`, `RSH_S3_ACCESS_KEY_ID`, `RSH_S3_SECRET_ACCESS_KEY`), plus the key and file
variables named below and `RSH_API_RULE_EXPORT_DIR`. The three secrets can be
read from files (`RSH_DATABASE_URL_FILE`, `RSH_CLICKHOUSE_PASSWORD_FILE`,
`RSH_S3_SECRET_ACCESS_KEY_FILE`, or `[secrets]`); empty files are refused; secrets print as
`[redacted]` and never appear in `Debug`.

Sections: `[retention]` (`apply`, `interval_secs`, `rebuild_days`; above), `[api]`, `[oidc]` (`issuer` https, or http to a loopback host; `audience`,
`groups_claim`, `role_map`), `[stores]` (`rsh-store`'s `StoreConfig`), `[secrets]`, `[limits]`
(adapter bounds), `[dev]`, `[[sharing.destinations]]` (established partners: `id`, `name`,
`kind`, `approved_by`, `approved_at`, `reference`, `allows_samples`, `max_tlp`; none by
default), `[validity]` (`enabled`, `request_ttl_secs`, `max_ttl_secs`, `[validity.approval]`
with `approver`, `approved_at`, `reference`; off by default, refused on without an approval),
`[credentials] keys_file` (`RSH_API_CREDENTIAL_KEYS_FILE`: the workers' credentials key file;
reveals then open the pipeline's record-bound seals with rsh-credintel's `SealOpener`, after the
grant check and the audit record, and return rsh-credintel's JSON form of the secret), `[world]
catalog_file` (`RSH_API_WORLD_CATALOG_FILE`: the operator's rsh-world product catalogue; content
is then generated and checked in process), `[world.policy]` (the world policy) and `[evidence]
recorder_keys_file` (`RSH_API_RECORDER_KEYS_FILE`: YAML or JSON list of the farm nodes' recorder
keys, `key_id` and `public_key` hex; custody records then say whether a manifest's seal was made
by one of them) and `[taxii]` (`[taxii.server]`: `rsh-publish`'s `TaxiiConfig`, API roots and
collections; `[taxii.write]`: its `TaxiiWriteConfig`, defaults of 10 000 objects per collection and
64 KiB per object; `[[taxii.collections]]`: `root`, `collection`, `read` (default `data.read`) and
`write` (default none) permissions; TAXII 2.1 is then served under `/taxii2/` behind the API's
own authentication, and every write is audited; its answers, errors included, are TAXII's
media type and error form. Without `[taxii.server]` every `/taxii2/` route answers the API's
own `404 not_found` problem document), `[sealing]` and `[delivery]` (above) and
`[detection] rule_export_dir` (where exported rules are written; see the detection module).

`rsh-api --print-openapi` prints the contract of the build (`schemas/openapi.json` is that
output). The document does not depend on what else is compiled: every object is in key order
and query parameters in name order, whether or not serde_json's `preserve_order` feature is on
(another workspace crate enables it, so `cargo test --workspace` builds with it).

- `--check` validates the configuration, prints it redacted and probes the stores and the
  identity provider; it opens nothing for writing. Exit 1 on a failed probe, 2 on bad config.
- `--migrate` applies the store schemas and exits. Serving never migrates; it refuses a
  reachable store whose schema is not current.
- Without a store configuration the binary refuses to start, unless `--dev-memory-stores`
  (or `RSH_API_DEV_MEMORY_STORES=1`) asks for `rsh-store`'s in-memory doubles, which it logs.
- `/healthz` is liveness; `/readyz` reflects the identity provider, the audit log and every
  store's `health()`. SIGINT/SIGTERM drain connections within `shutdown_grace`.

### Development API key

For local work (the console or a script against a local API) without an identity provider:

```
rsh-api --dev-memory-stores --dev-api-key-file ~/.config/rshoney/dev-api-key
RSH_API_DEV=1 RSH_API_DEV_API_KEY_FILE=/path/key rsh-api      # development stack, real stores
```

`[dev] api_key_file` (`RSH_API_DEV_API_KEY_FILE`, `--dev-api-key-file`), `api_key_roles`
(default `["admin"]`), `api_key_lifetime_days` (default 7, capped by the API key maximum).
Refused (configuration error, exit 2) unless `[dev] memory_stores` or `[dev] development`
(`RSH_API_DEV=1`) is set. At start-up `rsh_api::dev::mint_dev_key` creates an ordinary API key
(SHA-256 of the secret stored, owner `system:dev`, revocable, listed with the others), audits it
(`mintDevApiKey`), and writes the token to the file only: created mode 0600 under a temporary
name, synced, renamed over the target. The token is never logged, printed or returned; the log
names the key id and the file. Each start mints a new key and replaces the file; earlier keys
stay valid until they expire or are revoked.

### Fleet signing key and honeytoken minter

- `[signing] key_file` (`RSH_API_SIGNING_KEY_FILE`): the Ed25519 seed (64 hex digits) that signs
  the desired state, so farm nodes that trust its key id keep pulling after a restart. Without
  it the key is generated per process. `rsh-api --print-signing-key` prints the key id and
  public key as JSON (for the nodes' `trusted_keys`) and exits; a malformed file is refused
  without quoting it.
- `[honeytokens] keyring_file` and `kinds_file` (`RSH_API_HONEYTOKEN_KEYRING_FILE`,
  `RSH_API_HONEYTOKEN_KINDS_FILE`), both or neither: honeytokens are minted by rsh-honeytoken's
  keyring (`modules::honeytokens::keyring::KeyringMinter`) with the same files the workers'
  scanner reads, so the pipeline recognises what the API mints; each token is registered with
  `placement = "minter:<n>"`. Without them the development minter's values are recognised by
  nothing (a warning says so at start-up).

## Nothing succeeds on a stand-in

Every port has an in-memory default for tests and development. `inventory::classify` says what
each is worth: built in, required, a capability, or a reviewed stand-in that cannot report a
success that did not happen. `tests/it/inventory.rs` fails on an unclassified one. The binary
builds with a strict `StandInPolicy` unless it runs on `--dev-memory-stores` or `[dev]`:

- a capability without an adapter answers `501` with `code: not_configured` and `capability`
  (`backups`, `case_sync`, `session_control`, `lab_replay`, `fidelity_lab`, `retention`,
  `single_sign_on`, `audit_forwarding`, `webhooks`, `notifications`,
  `kill_switch_notification`, `rule_export`, `honeytoken_minting`, `world_content`,
  `cti_sharing`, `credential_validity`, `report_schedules`,
  `report_delivery`, `live_alert_config`);
- outside development it does not start without a required adapter (the stores, the sealing
  and signing keys).

`getRetention` says `enforced: false` while nothing applies the settings, and `not_enforced`
says why.

**Capability list** (`listCapabilities`, `GET /api/v1/capabilities`, any signed-in role), so that a
console can disable an action before the first try. One entry per capability: `id` (the
`capability` member of the `501`), `configured`, `detail` (the text of the `501`) and
`operations`, each with its `operation_id` and, when only some requests of it are concerned, a
`variant` (`field`, `value`; `non_empty` stands for a list with something in it). It holds names
and fixed texts only. It is read from the ports of the running application and from
`inventory::REFUSALS`; a new refusal goes there. `tests/it/capabilities.rs` asks for every listed
entry on a server without the adapter and compares the answer, and checks that the operations
declaring `501` and the listed ones are the same. That test cannot find a new request variant of
an operation that already declares `501`. `configured: true` means an adapter is there, not that
its far side answers. One exception: `fidelity_lab` and `lab_replay` are configured only once a
lab worker is registered, as the operations that queue a job ask; until then their listed
operations are those that refuse, not the reads of what a lab recorded.

No adapter is provided, on purpose, for:

- `backups`: the stores are backed up by the deployment with the database's and object store's
  own tools (`deploy/README.md` runbooks); the API has no channel to them;
- `credential_validity`: decision D7 keeps checking attempted passwords off until Legal and the
  DPO approve;
- `single_sign_on`: who can sign in is set in the server's configuration file and the identity
  broker; nothing here can prove a change was applied and left an administrator able to sign in;
- `session_control`: no channel to the farm exists for handing a running session to a twin.
  `end_session` works without one (a session kill switch).

**Retention** (`backend::retention::StoreRetention`). One rule for deletion, written in
`rsh_store::jobs`: no store deletes by itself; one pass deletes, in small steps, and a step
deletes only what is older than the period of its class and what no case that is open, on legal
hold or inside its legal period refers to, by any link. `[retention] apply` is off by default
because it deletes data; turn it on in one deployment only.

- **With `apply = true`** the settings of `getRetention` become the tier move of the events table
  and the lifecycle rules of the four buckets (staging, aborted uploads, old versions,
  transition: no rule expires data by age). Every `interval_secs` (default 3600, 60 to 86 400),
  and after a change, one API process, holder of a lease, runs a pass: events one class and one
  day partition at a time, credential rows in batches, captures and pcaps a page at a time, the
  roll-ups past their periods, after rebuilding the settled ones.
- **A step** holds the rules lock, reads the settings and the cases, sends one delete, waits
  until ClickHouse has nothing under way, and releases. It stops the delete (`KILL MUTATION`)
  after 10 minutes, or 2 seconds after a protection asks for the lock, and then still waits for
  the work the delete had started: a killed delete goes on for a moment and commits. If the
  settings changed since the pass began, the pass stops and the next one starts over. If the
  set of references the delete was sent with is no longer whole when it runs, it takes nothing:
  the pass stops it, says so among its problems, and the next pass writes the set again.
- **What a pass deleted** is in its record and in the audit log however it ends: finished,
  stopped by a change of the settings, taken over by another process, failed, or stopped with
  the server. Where a delete cannot be counted afterwards, what it was sent for is recorded and
  the problems say so.
- **When the server stops** (SIGTERM, Ctrl-C) a pass gets the signal itself. It sends nothing
  more, stops the delete under way, counts, records and audits what had gone, within 8 seconds
  of the signal; the process waits for it (9 seconds at most once the last request is over).
  That fits the grace period of compose (10 s by default) and of Kubernetes (30 s): **do not
  set a shorter one**. A delete that cannot be confirmed stopped in half of that time is said
  so among the problems.
- **A pass cut short** (the server stops, another process takes over, the settings change, an
  error) after it deleted something says so and why in the audit log (`retention.cut_short`),
  next to the entries that count what went.
- **A process that dies in a pass** (crash, `SIGKILL`, a grace period that is too short) leaves
  no count. Before each delete the pass writes where it is; the next pass that finds this says
  in its record and in the audit log (`retention.unfinished`) when the pass began, which class
  and day it was at, and that the number is not known.
- **Protection before the answer.** Attaching an item, opening a case from a session, linking an
  alert, reopening (by hand or by the case tool) and holding take the rules lock, remove any rule
  that deletes by itself, wait for or stop every delete of events under way whoever sent it (a
  client that gave up, a dead process, the other replica), stopped ones whose work still runs
  included, and only then store. All of it within
  20 seconds, else 503 and nothing is stored. A call that stored its change but could not then
  mark the stored objects answers 503 too, naming the store that failed; `holdCase` marks them
  again. An erasure's delete of
  events is stopped like any other: ClickHouse answers it with an error, the request says
  `failed` and why, and has to be run again. No product code runs erasure requests today: no
  route, job or command calls `erase_source`.
- **The lock** is a lease of 60 seconds, renewed while held, so a process that dies blocks
  holds for about a minute. A delete is sent only just after a renewal. One case is left: a
  process suspended longer than the lease between that renewal and the send. Its delete of
  events still spares what was protected meanwhile (the references are read when it runs). A
  delete by key is not covered: one capture, or the credential step the process had begun, which
  is up to 1 000 rows (the lock is renewed before a step, not before each page of it).
- **Hosts must have synchronised clocks** (NTP). A lease is dated by the clock of the host that
  takes it, so a replica whose clock is ahead by more than what is left of a lease takes it
  while the holder still counts on it: 90 seconds ahead takes a rules lock that was just
  renewed. Evidence is then kept by the same rule as above: a delete is sent only just after a
  renewal, which now fails, and a delete sent before is found and stopped by whoever took the
  lock. What is left is the same case as above, between a renewal and the send.
- **Counting.** The first pass, and every pass under a period shorter than the last pass had
  (setting, configuration, or a class that had none), only counts: `retention_pass`, served as
  `last_pass` of `getRetention`. Deletion starts one interval later.
  `previewRetention` (`GET /api/v1/admin/retention/preview`, the periods as query parameters)
  counts what a pass under other periods would delete, and stores nothing.
- **A change** of the settings is stored and then wakes a pass: no call deletes. When a store
  cannot be told to keep the evidence, the answer is 503 and nothing is stored.
- **Start-up and `--migrate`** first remove the delete rules an older version set (ClickHouse
  TTL, the bucket's capture expiry rule), in both modes, and wait until no merge can still delete
  by one (at most 2 minutes). Until that succeeds no pass runs; `retention does not start` is
  logged, `getRetention` says `enforced: false`, and it is tried again every minute or interval.
  A delete rule found later (set by hand) makes `enforced` false and the next pass removes it.
  **Stop every process of an older version before `--migrate`**: one still running puts its
  delete rule back after the migration has removed it.
- **With `apply = false`** nothing is deleted by age. Start-up does the removal above and stops
  any delete left under way. Settings cannot be changed (`not_configured`). Legal holds work:
  they are recorded and enforced.
- **Recordings (`captures_days`).** The workers write one `recordings` row from the last event
  of a session. Every pass first reads the manifests not read yet from the captures bucket and
  records which stored objects each recording names. A recording past the period (age of the
  last event) is removed unless, as of now: a case refers to the session; an analyst follows
  the session or its actor (an active pin); one of its stored files is flagged or held; or an
  alert above low severity names it. Each of its objects goes only when no other recording,
  stored-file record or case names it and it is not an evidence package or disclosure archive.
  The pipeline writes a stored-file record for every session file: it keeps the recording's
  copy while it is flagged, held or above low severity, and while neither the artifacts nor
  the samples bucket has the file.
  - While a recording is more than a day old and not read, no recorded object is deleted: it
    may name any of them. After 7 days without a readable manifest it is `unreadable`, counted
    and named in the pass's problems; what its bytes show is kept.
  - Before anything goes, rows are added from the session rows (`capture_sha256`) for the
    sessions of every case, followed or above low severity, so that a session no worker
    registered protects what it recorded; nothing is deleted until they are read. One that was
    recorded (connections or files counted) and has no manifest known is named in the pass's
    problems. rsh-store's README says what stays unknown.
  - While a recording of the last 7 days comes from a farm node that does not mark the bytes it
    offers again, no recorded object is deleted, and the pass says so.
  - The first pass that looks at recordings only counts, also after an upgrade.
  - An object written or offered again less than 7 days ago stays: an upload of an object the
    store holds is skipped, so a session still running may rely on it.
  - Objects that no row names are never deleted: those written before registration began,
    those of a session whose last event was lost, bodies stored after the manifest was sealed,
    reports. They are counted at most daily (`last_pass.recordings.unnamed`).
  - A legal hold locks the objects of the case's sessions where the bucket has object lock. It
    answers 503, naming sessions, while a recording of one has not arrived, cannot be read, or
    is known to exist with no manifest known: the hold is recorded and the rest is protected.
    A session still running does not make it fail (until it has run for 6 days).
    With object lock, a case whose recordings name some thousands of objects may exceed the
    request time: raise `RSH_API_REQUEST_TIMEOUT_SECS` and ask again (a release that does not
    finish leaves the case held).
  - An erasure removes the source's recordings except those of a held case. No route runs an
    erasure yet (above).
  - `last_pass.counts.captures` and the preview count recordings, not objects.
  - Upgrade every worker and farm node before `[retention] apply` is turned on.
- **What a case keeps.** The events, credential rows and stored files its items refer to, and the
  sessions of every alert linked to it (from the case or from the alert page).
- **An alert with more sessions than its list.** `sessions_total` and `sessions_cut` say so on
  the alert, `sessions_total` on the case item, and `evidence_sessions` in the answers of
  `linkAlertToCase` and `addCaseItem` says how many the case keeps and whether that is all of
  them. It is all of them when the alert is grouped by source address, decoy or both (they are
  read from the events); otherwise only the listed ones are kept: attach the others as items.
  A row from before the cut was recorded, with 32 sessions or more, is taken for cut.
- **An alert of a kept case stays with it.** `linkAlertToCase` answers 409 when the alert's case
  is on legal hold, or closed and inside its legal period, and the request names another one. An
  alert of an open case that is not held can be moved (that is how a wrong link is corrected);
  the move is audited and the alert stops being that case's evidence. So one person can still
  reopen a closed case, move an alert out and close it again: three audited calls.
- **The legal period.** Closing a case sets `retain_until` = `closed_at` + `case_legal_days`
  (a retention setting; default and floor 365 days, set by the project owner). Closing
  releases nothing at once. A closed case without a date (closed before this) is kept the legal
  period from its closure. A file linked to any case, however old, is still kept.
- A legal hold is set by one administrator (`holdCase`, which also puts object-lock holds on the
  stored objects when the bucket has object lock) and lifted by two (an admin change of kind
  `legal_hold_release`; a release that fails leaves the case held). An erasure request is stopped
  by a legal hold, not by a case being open.

A period below its floor takes two people. Floors, days: events 90 hot and 365 in all, events of
internal decoys 365 ("as events"), attempted credentials 90, captures 30, the legal period of
cases 365 (docs/06 §8). The plan gives no period for the per-source roll-ups (365), the
aggregates (1825) and the staging objects (1): their floor is the default in force when nothing
is set.

- `enforced: true` only when no store has a rule that deletes by itself, the tier move and the
  bucket rules read back as these settings, and the last pass ran with them, deleted (not only
  counted), found no problem, left nothing over and is not older than two intervals plus an hour.
  Otherwise `not_enforced` lists the reasons, each with a machine-readable `reason`
  (`not_applied`, `not_started`, `stores_unreadable`, `store_rules`, `no_pass`, `counted_only`,
  `settings_not_passed`, `pass_overdue`, `work_left`, `pass_problem`) and a `detail` in words,
  from which the credentials of URLs are removed.
- Settings in force before the first change are those of `[stores.retention]`.
- **Grants of the ClickHouse user** (on its database `<db>`): `SELECT, INSERT, ALTER, CREATE
  TABLE, CREATE VIEW ON <db>.*`, `SELECT ON system.mutations`, `system.merges`,
  `system.processes`, `system.server_settings`, `system.merge_tree_settings` and
  `system.metrics`. `ALTER` covers the deletes, the TTL changes and `KILL MUTATION`. `SYSTEM
  TTL MERGES` is not used any more. A server where one is missing says so at start.
- **A mutation pool that can leave a delete waiting unseen** (more threads free for merges than
  `number_of_free_entries_in_pool_to_execute_mutation` allows for; see `rsh-store`): retention
  does not start, and no pass deletes. Both say why.
- **A delete that got no answer** is not reported as not done: the pass says it may still run,
  leaves that class for the next pass, and a delete still under way is stopped before any protection
  is answered.
- `--migrate` also removes the delete rules of existing tables and of the captures bucket.
  After an upgrade it records the new schema checksum: until then readiness says the schema
  differs.
- Not expired: sessions, visits, findings, source links and alerts (no period is declared for
  them), and the audit log (never deleted).

**Audit forwarding** (on whenever `[delivery]` is; `backend::audit_forward`). An integration with
`forward_audit` gets the hash-chained log: over `https://` as `application/x-ndjson` (one record a
line, `x-audit-first-seq`, `x-audit-last-seq`; the secret `authorization` is the `Authorization`
header, else the secret `token` as `Bearer`), or over `tls://host:port` (`siem`) as RFC 5424 with
`seq`, `hash` and `prev_hash` as structured data and the record as the message (plain settings
`facility`, default 13, `hostname`, `app_name`, `sd_id`). At least once: a cursor per
integration (`audit_cursor`) moves after the destination took the records (HTTPS 2xx; syslog has
no acknowledgement, a completed write counts), so a failure sends them again after a pause of up
to five minutes. A new destination gets the whole log, unless its setting `start` is `now`.
Before each batch the record sent last must still be in the log with the hash it had, and each
new record must follow the one before. A restored, cut or rewritten log stops the destination
until an administrator calls `resetAuditForwarding`, which sends the log again from its first
record (also for a `start = "now"` destination; receivers tell records apart by `seq` and
`hash`). Where the stored log itself does not continue (`broken_at` on the integration), the
reset takes `accept_break_at`: that record and what follows are sent, the record carrying
`chain_break` (expected `seq` and `prev_hash`, who accepted it, when and why). One
administrator, with a reason, audited; at most 100 breaks; a record changed again stops again. `audit_forwarding` on the integration shows the last record taken, the failures, what
went wrong ("stuck at record N: …", so a destination that refuses a batch with a 4xx is seen)
and whether it is stopped. A record over 60 KiB goes without its `detail` (`detail_omitted`).
Only addresses outbound delivery may reach are used (`allow_networks`, `deny_networks`,
`ca_file`); one process forwards at a time (lease). Creating or enabling a forwarding
integration without an endpoint is refused.

Verified against local TLS receivers (HTTPS and syslog) in tests, not against a SIEM product.

**Profile registry** (`modules::profiles::registry`). The registry is derived from the latest
uploaded release of each profile (at most 2000 files, 64 MiB), verified against the release keys
the deployment trusts (`BundleTrust`; with none, a signature reads `unverified`), and kept in
the state store, so it answers after a restart. Titles, affected ranges, vuln packs and the lab
pages of a profile come from it. A server without an uploaded release knows nothing.

**Stored asset inventory** (no `[inventory]`; `modules::exploits::imports`). Administrators upload
an export under a source name (`PUT /api/v1/asset-inventory/imports/{name}`, JSON as below, or
`…/{name}/csv`, RFC 4180 with one row per asset and software; `asset_id` is required, the other
columns are `source`, `hostname`, `addresses`, `owner`, `business_unit`, `internet_facing`,
`last_seen`, `decoy`, `software`, `vendor`, `version` and `vuln` for a scanner finding). At most
32 MiB and 100 000 assets an upload, 16 imports, and in all the imports 200 000 assets,
1 000 000 software entries, 1 000 000 scanner findings and an estimated 256 MiB of entries and
findings in memory; one asset has at most 64 addresses and 1000 software entries. An upload over
a bound is refused (`422`), so an accepted one never makes the report fail. CSV is read a row at
a time and stops at the row that passes a bound, or when the request is gone. The write runs in a
task of its own: a request cut off by the time limit before the final write puts nothing in force
and leaves no parts; one cut off during that write may still take effect, and the import list
says whether it did. Parts whose writer never came back (the server stopped) are removed by the
first upload or deletion an hour later. The correlator over the imports is put together after a
change and once a day, by one task however many requests ask; a request that runs out of time
does not stop it. An import older than 14 days no longer counts. The product mapping is stored too (`GET`/`PUT
/api/v1/asset-inventory/product-mapping`, `If-Match`); names it does not list never match and are
returned by the upload. With nothing current, the exposure report names no asset and no source.
A server with `[inventory]` answers `409` to uploads. Unlike `[inventory]`, uploads do not publish
`estate_exposure` for the alert stage.

**Why a version could not be compared** (`version_unknown_reason`): `not_reported`,
`no_affected_range`, `unreadable` (no digit, an epoch such as `2:1.1`, characters outside ASCII),
`less_precise` (`9.4` against a bound `9.4.2`), `unknown_suffix` (a suffix whose order is not
known, or an affected build followed by a package revision: `1.24.0-1.el9` against `1.24.0`),
`different_scheme` (a number against a letter, a date or year against a release number, two
dates whose first parts have another number of digits such as `2023-12-01` and `20231201`, or a
package revision where the bound goes on with the release: `9.4-3` against `9.4.2`). What follows
`-`, `_`, `+`, `,` or a space is a package revision or a build: a build of the fixed release is
past the fix, and one of an earlier release is before it. A pre-release word is read the same
after any number of zeros (`7.0.0-rc1` is `7.0-rc1`). An asset whose version is certainly
outside every range is left out.

**Exposure correlation** (`[inventory]`; `connectors::inventory`, `backend::estate`). The server
imports an export of the organisation's assets from a file (`path`) or an HTTPS endpoint (`url`,
`token_file`, `ca_file`; no redirect, no proxy, `max_bytes`), now and every `interval_secs`
(3600). An EASM, asset database or scanner export is mapped to this document by the operator:

```json
{"generated_at": "2026-05-01T06:00:00Z",
 "assets": [{"id": "a1", "source": "attack_surface|inventory|scanner", "hostname": "…",
             "addresses": ["10.0.0.5"], "owner": "…", "business_unit": "…",
             "internet_facing": true, "last_seen": "…", "decoy": false,
             "software": [{"name": "…", "vendor": "…", "version": "…"}]}],
 "findings": [{"asset_id": "a1", "vuln": "CVE-…"}]}
```

`mapping_file` (required) says which names of the export are which products of the profile
catalogue: `products: [{name, vendor?, product, as_vendor?}]`, compared without case. No product
name is guessed: unmapped software never matches (the log counts it). Unknown members, control
characters, oversized values, a finding on an unlisted asset and a future `generated_at` refuse
the whole export. Leave `findings` out when there is no scanner.

- Ageing: an asset whose `last_seen` is older than `max_age_days` (14) is dropped; an export
  older than that no longer counts. A failed or refused import keeps the previous one until then.
  With nothing current the exposure report lists no asset and **no source as available**.
- A source is available when the export has entries from it (`scanner`: also when `findings`
  is present). Assets tagged `decoy` are never reported.
- Severity input (PostgreSQL stores only): after each import, the actor-state namespace
  `estate_exposure` holds per vulnerability `{product_run, exposed_assets,
  internet_facing_assets, as_of}`, expiring with the export. `exposed_assets` counts affected
  and scanner-confirmed assets, not unknown versions. A vulnerability whose products are neither
  present nor all mapped has no document (unknown, not absent). The alert stage reads it
  (`rsh-workers`).

Verified with invented exports, from a file and a local TLS server; not against a real EASM,
asset database or scanner, whose export the operator has to map.

**CTI sharing** (`[cti]`; `connectors::cti`). `shareArtifact` sends to the partner of
`[[sharing.destinations]]` that has a `[[cti.connectors]]` entry: kind `taxii` (STIX 2.1 objects
added to `…/collections/{id}/objects/`; `token_file` as Bearer or `basic_file`) or `misp` (an
event added with `/events/add`; `token_file` is the API key). `ca_file`, https only, no redirect.
A partner without an entry answers `not_configured`; `[cti] producer_name` names this side.

- Marked with the share's TLP, never above the partner's `max_tlp`. TAXII uses the four TLP
  marking definitions of STIX 2.1; TLP:AMBER+STRICT needs `amber_strict_marking` or is refused.
- Sent: the sample's digests, size and type, and its names, family, addresses, domains, URLs and
  decoded-payload digests that pass the sharing module's guard (decoys, sensors, internal and
  reserved ranges and names, the allow-list). What does not pass is left out and counted. The
  STIX objects and the MISP event never say who shared, why or for which case, nor give source
  addresses or strings that are not known to be file digests, addresses or names (password
  hashes, e-mail addresses, paths, keys). A sample sent with them does say more (below).
- Samples go only when the partner `allows_samples` **and** the connector sets `send_samples`:
  the platform's encrypted archive. **Its custody record gives the partner the requester
  (`user:<subject>`), the reason typed for the share and the case**, as they are: the guard does
  not run on them. Without it a share with `include_sample` is refused.
- A share is recorded only when the server took it (TAXII status without failures, MISP answers
  with the event); `remote_reference` is `taxii:<status>` (` (pending)` while the server is still
  processing: it is not polled) or `misp:<uuid>`.

Verified against `rsh-publish`'s own TAXII server and a MISP stand-in over TLS; not against a
third-party TAXII server or a MISP instance.

**Case sync** (`[case_tool]`; `connectors::case_tool`, `modules::cases::sync`). `syncCase` and a
poller exchange cases with the organisation's tool over HTTPS. **The case's title, description
and notes reach the tool as they were written: the opsec filter does not run on them**, so
decoy addresses, sensor names and internal names in them are sent too. No product is assumed: the
operator writes `template_file`.

```yaml
system: tracker                      # the name shown on linked cases
find:                                # by our identifier, before creating
  path: "/api/cases?external={{case_id}}"
  key: "/0/id"                       # JSON pointer to the key; absent: not found
create:
  method: POST                       # POST, PUT or PATCH
  path: "/api/cases"
  body: { title: "{{title}}", external: "{{case_id}}", state: "{{status}}" }
  key: "/id"
update:
  method: PATCH
  path: "/api/cases/{{key}}"
  body: { title: "{{title}}", state: "{{status}}", owner: "{{assignee}}" }
comment:                             # optional: without it, notes stay here
  method: POST
  path: "/api/cases/{{key}}/comments"
  body: { message: "{{comment}}", ref: "{{comment_id}}" }
get:
  path: "/api/cases/{{key}}"
  status: "/state"
  assignee: "/owner"                 # optional
  updated_at: "/updated"             # optional: RFC 3339, or epoch (ms or s)
link: "https://tracker.example/cases/{{key}}"    # optional
status: { open: New, investigating: InProgress, closed: Resolved }
also: { Duplicate: closed }          # more of their states
assignee_prefix: "user:"             # theirs `ann` is our `user:ann`
```

A body member that is one placeholder alone takes its type and is left out without a value.
Bodies may use `case_id`, `key`, `title`, `description`, `status`, `severity`, `assignee`,
`tags`, `resolution`; comments also `comment`, `comment_id`; paths and `link` only `case_id` and
`key` (percent-encoded).

- Settings: `url`, `template_file`, `token_file` (`Authorization: <auth_scheme> <token>`,
  default `Bearer`), `ca_file`, `poll_secs` (300; 60 to 86 400; 0: on request only). https only,
  no redirect, no proxy.
- Once: a case is looked up with `find` before it is created, so a lost answer does not make a
  second one. Every write carries `idempotency-key`. A note is added once. What both sides last
  agreed on is the `case_sync_state` document.
- Status and assignee go both ways: a field changed on one side goes to the other; changed on
  both, the later `updated_at` wins. Title and description are ours. Comments written in the
  tool are not read. A state of theirs that the template does not map is not overwritten.
- The poller touches only cases linked by `syncCase` (closed ones for 30 days), writes only
  where a side moved, is audited as `system` (`cases.sync`), runs in one process (lease) and
  stops a pass after five failures in a row.

Verified against a local stand-in over TLS; not against a real case tool.


**Alert configuration** (`modules::detection::live::LiveAlertConfig`). `rsh-workers` on the same
state store reads the console's rules, routes, maintenance windows, suppressions, known scanners
and allow-list, and reports what each engine instance runs (`rsh-workers` README, "The console's
configuration and lists"). `backend::alert_config::ReportedAlertConfig` reads those reports. It
is registered when the server has the actor-state documents it shares with the workers;
without them, creating or replacing a route, a window or a suppression answers `501
not_configured` (`live_alert_config`) and every rule carries `enforced: false`. Reading and
deleting what is stored keeps working.

- `enforced` is true only when **every** live instance runs the stored revision of the rule,
  loaded no earlier than it was written. An unreadable report counts as an instance that runs
  nothing. No report: `false`.
- A route is refused (`422`) when an enabled route names a destination that not every live
  instance delivers alerts to, when the destination's kind cannot carry its `channel` (`siem`:
  intake or syslog; `syslog`, `chat`, `paging`, `webhook`: the same kind), when `channel` is
  `email` (no sink sends mail), when it sets `integration` (the workers use their own
  destination configuration), or when another route has the name. A disabled route is not
  checked against the destinations. An enabled route cannot be written while no worker runs.
- A disabled route is not an absent one: its destination gets **nothing** until the route is
  enabled or deleted. While every alert destination of the running workers has a disabled
  route, a write of a route (accepted) and every read of routes carry `warning`, for the
  console to show. It is computed at each answer, never stored, and nothing is said while no
  worker reports.
- `GET /api/v1/lab/presence` (`data.read`) says whether a lab worker is connected and when it
  was last seen, nothing else. "Connected" means seen within the last five minutes.
- A suppression or mute takes only the filters known when a rule fires: `rule`, `severity`,
  `source.ip`, `decoy`, `session`, `actor`. Another field or free text is refused.
- Stored suppressions and windows are accepted whether or not an instance is running: they are
  not applied until one reads them.
- The engines take the console's alert records as a set: one record they cannot take holds back
  every change. Rules, suppressions, routes, windows and known scanners then carry `refused`,
  the engine's reason naming the record at fault (from any instance, at most 4096 characters).
  It is absent when the engines take the set, and when no worker reports. A refused set does not
  hold the allow-list back.
- Known scanners and allow-list networks and names are read by the functions the workers read
  them with (`rsh_alert::console::values`): a value is stored in its one form
  (`192.0.2.0/24 ` as `192.0.2.0/24`, a bare address as a host network, names, digests and
  hexadecimal fingerprints in lower case) or refused (`422`), so an `xn--` label that does not
  decode, a numeric last label, an IPv4-mapped network with a prefix under 96 and a network at
  `::` with a prefix of 1 to 95 are not taken. Each list takes at most 10,000
  entries (`422 policy_violation`).
- A record stored before those checks may be one the workers cannot read. They then hold back
  what it might allow (`rsh-workers` README) and allow-list entries and feeds carry `refused`,
  naming what is held back and the record. It concerns what the workers deliver: this server
  goes on serving what was published through it.
- This server's own guards read a stored record as the workers do, whatever form it was stored
  in. A record that cannot be read refuses what it might allow: a new feed entry
  (`allow_listed`) and a block (`block_source`). A record that does not decode at all fails the
  request. Entries already in a feed stay served: they are left out for the records that can be
  read, not for one that cannot.

**Written here for another component.** `inventory::HANDOFFS` lists every store the API writes
for somebody else to read, with the file that reads it or none yet; a test fails on a store that
is in neither that list nor the list of the API's own, and on a reader that no longer reads it.

## Stored secrets

`[sealing] key_file` (`RSH_API_SEALING_KEY_FILE`): lines `<key id> <64 hex digits>`, the first
key seals (ChaCha20-Poly1305, bound to the secret's name), every listed key opens; the file must
not be writable by the group or readable by others (mode `0600` or `0640`). To rotate, add a new
first line, restart, call `resealSecrets` (`POST /api/v1/admin/secrets/reseal`, `admin.manage`,
audited; it reports what it could not open), then remove the old line.

The context a value is sealed with names its record, so a sealed value copied into another
record does not open there:

| Sealed value | Context |
|---|---|
| webhook signing secret | `rshoney.webhook.secret/{webhook id}` |
| honeytoken value | `rshoney.honeytoken.value/{token id}` (its lookup hash is keyed with `rshoney.honeytoken.value`) |
| integration secret | `rshoney.admin.integration.{integration id}.{field}` |
| the probe of `resealSecrets` (an empty value) | `rshoney.admin.reseal` |
| captured credential secrets sealed by `rsh-core` producers | `rshoney.credential.secret`: **the same for every record**, so one moved to another attempt opens there. The pipeline's own seals (`rsh-credintel`) are bound to their record |

API keys, node credentials and feed keys are not sealed: only their hashes are stored. There are
no TOTP or recovery secrets.

## Webhooks and notifications

Events are queued on the state store, so they survive a restart, and delivered over
`rsh-publish`'s guarded HTTPS client with
retries, an HMAC-SHA256 signature of `"{timestamp}.{body}"` (`RSH-Signature`, `RSH-Timestamp`)
made when sent, and dead letters (`listDeliveries`, `retryDelivery`, `discardDelivery`).
`[delivery]`: `enabled`, `allow_networks`, `deny_networks`, `user_agent` (default
`webhook-delivery`), `ca_file`, `poll_seconds`, `miss_surge`, `notification_url` and
`notification_secret_file` (live pins, kill switches, report recipients). Payload schemas are in
the contract's `webhooks`.

**Where deliveries go.** HTTPS only; redirects and proxies are not followed. Private, loopback,
link-local and other special-purpose addresses are refused unless `allow_networks` lists them
(a network wider than `/8`, or `/7` for IPv6, is refused at start), `deny_networks` wins over
it, and both apply to the IPv4 address a NAT64, 6to4, Teredo or IPv4-compatible address
carries. The address checked is the one connected to. A webhook URL that is such an address
written out (or `localhost`) is refused when it is created or changed, and so is a
`notification_url` at start; a name is judged at each delivery.

**Bounds.** At most 500 deliveries wait per destination and 8 000 in all, shared evenly between
the destinations that are down; beyond, the oldest become dead letters. Kill-switch
notifications are sent first and given up last, critical alerts come next, and both take the
place of something else when the queue is full. When a kill-switch notification cannot be
queued, or no notification target is configured, the switch engages all the same and the answer
carries `notification_failure`; so does a switch whose process stopped before it had queued the
notification.

**Receivers and duplicates.** `RSH-Delivery-Id` is **not signed**. It is stable across the
attempts of one delivery, but a receiver that drops duplicates by it trusts a header: whoever
holds a captured delivery can send it again under a fresh id (within the timestamp window the
receiver accepts), and whoever can rewrite headers on the way can give a genuine delivery an id
already seen, so that it is dropped. Neither can change the body without the secret: reject old
timestamps and drop duplicates by signed content, the object's id in the body together with
`event` (`alert.id`, `trip.id`, `artifact.sha256`), or a hash of the body, which does not change
between attempts.

**Events found by reading the stores** (`outbound/watch.rs`): new alerts, trips, artifacts and
miss surges. They are ordered by the time their row was written, not by the event's own time,
so an alert delivered days late by a sensor that was cut off, or dated ahead, is announced
once, with its own times in the body. A new subscriber gets no history, except that one created
within 10 minutes of the last subscription going takes over where that one stopped. The first
subscriber counts from the first look after it was created (`poll_seconds`), so what is written
in between is not announced. Each look goes back 10 minutes before the newest write time seen:
a row that becomes visible more than that after a row written later than it (a transaction held
so long, or writers whose clocks disagree by that much) is not announced. The machines that
write to the store therefore need synchronised clocks (NTP). A row dated ahead does not move
the mark past the rows of the present, and a row that cannot be read is logged and passed over.

**Given up, and kill switches.** A delivery that becomes a dead letter raises an alert (rule
`delivery.dead_letter`), high, one per destination and UTC day; a kill-switch notification has
a critical one of its own, one per destination and change, naming the switch. It is listed and announced to `alert.raised` subscribers like any alert; when that
announcement is itself given up, nothing further is raised. A kill switch carries
`notification`: `of` (`engaged` or `released`), `state` (`queued`; `delivered`, the receiver
accepted it; `given_up`, with the last error; `not_queued`), and when.

## Fleet health, honeypot tags and production sightings

- **What a node says it runs.** A node may send `rsh-desired-generation` (the desired state it
  applies, `0` for none) and `rsh-active-sessions` with its pulls. A sensor that says its
  generation is `lagging` while it is behind a generation published at least two minutes ago.
  What was said more than `node_stale_after_minutes` ago is not used. `rsh-edge` and
  `rsh-farm` do not send these headers yet; a farm node's generation also comes from its content
  report. On the stores, sessions in progress are otherwise counted from the events: sessions
  opened in the last hour with no `close` event, our own tooling aside.
- **Honeypot tags** (`/api/v1/fleet/honeypot-tags`): a finding that a decoy is publicly called a
  honeypot, with who says so and when, recorded by an analyst or imported by address (at most
  1000 at a time). The platform looks nothing up: no decoy address leaves it this way. A
  finding stands while the decoy keeps the address and nobody cleared it. Fleet health lists
  the standing ones on the decoy's row (`honeypot_tags`); while one stands an exposed decoy is
  `burned` and carries the rotation advice of docs/03 §12, `since` the first time it was seen.
- **Production sightings** (`POST /api/v1/honeytokens/trips`, permission `detection.write`, so a
  SIEM's API key has the `detection` role): a token by identifier, by value, or in a log line
  (only with a keyring minter, which recognises its own values). Values and lines are used to
  find the token and no part of them is stored, logged or audited. A sighting is recorded once
  (by the SIEM's `reference`, else by token, system, source, field and time) and raises one
  critical alert (`honeytoken.production`) per token, system and day. Its own rate limit:
  `[api] intake_reports_per_second` (20) and `intake_burst` (500), counted in reports; a batch
  is taken whole or not at all, and `Retry-After` is when there is room for all of it.

## What partners and strangers see

- **STIX and TAXII.** Every indicator of a TAXII collection carries a TLP marking definition of
  STIX 2.1: the entry's, else the feed's, else `[taxii] default_tlp` (`amber`); AMBER+STRICT,
  which the specification lacks, is `[taxii] amber_strict_marking` or else RED. The pipeline's
  published STIX feeds are collections too.
- **Names.** Client fingerprints use a custom object type: `x-client-fingerprint` for a new
  installation, `x-rshoney-client-fingerprint` for one that already had feeds (its partners
  match on it), or `[taxii] fingerprint_object_type`. The choice is recorded as the server
  starts and kept.
- **Public routes.** `[api] neutral_public` (`RSH_API_NEUTRAL_PUBLIC=1`, off by default):
  `/healthz` and a ready `/readyz` answer with an empty body, `openapi.json` answers `404`, and
  every problem has `type` `about:blank` (as the partners' feed routes always do).
  `getAuthConfig` still describes sign-in.

## Public API

```rust
let backend = Arc::new(StoreBackend::new(state, events, query_limits, buckets, env.clone(), limits));
let app: App = backend.install(ApiBuilder::new(env, config))
    .with_oidc(oidc)
    .with_port::<ShareSettings>(Arc::new(partners))   // any port; defaults otherwise
    .build()?;                                         // BuildError on clashing schema names
rsh_api::server::serve(listener, app.router(), &config, shutdown).await?;
rsh_api::deploy::{DeployConfig, OpenStores}            // configuration and store opening
rsh_api::dev::mint_dev_key(&app, development, &DevKey { path, roles, lifetime }).await?;
let tail = Arc::new(LiveTail::new(app.state().clone(), events, sessions, TailLimits::default()));
tokio::spawn(tail.run(Duration::from_secs(1), shutdown));   // the live feed on the stores
```

## Behaviour reference

- **Errors** are `application/problem+json` with a stable `code`; causes go to the log only.
- **Lists** are parsed against the operation's field catalog into a typed tree; enumerations
  (severities) sort in their declared order; cursors are keyset positions bound to the query.
- **Authentication.** OIDC bearer tokens; API keys `rshk_…`; node tokens `rshn_…` (issue,
  rotate with an overlap, revoke) reach node routes only and never stand in for a person.
- **Authorization.** The matrix is data. Two-person changes run on `Approvals`: decoy exposure,
  egress and twin policy, kill-switch release, and the administrative changes (SSO, retention
  below the floor, audit forwarding off). `Approvals::authorise` reuses the route's decision
  and accepts a named-grant decision.
- **Audit.** Each write is audited exactly once, in the same transaction on the state store
  (`audit_write`), before any outside effect otherwise (`audit`). A failed audit write fails
  the operation (`503 audit_unavailable`); a success without a record is `500 audit_missing`.
  A request that files a platform approval writes two objects: the approval's record carries
  the operation's name (`createDisclosure`, `createFeed`, `checkCredentialValidity`…), the module's
  own object its named action (`sharing.disclosure.request`, `sharing.feed.request_external`,
  `credentials.validity_check.request`, `profiles.version.override_request`), both naming the
  approval. On a route that lets any of several permissions in (the approval routes, the
  kill switch), the records of a two-person step name the permission, mode and grant that
  `Approvals::authorise` accepted, not those of the first permission the caller holds. A
  refusal names no mode when it is about another permission than the route's decision.
- **Profiles.** A version is registered in `development`; `canary` and `fleet` are reached
  only through `promoteProfileVersion` (fidelity gate, two-person override); replacement
  changes the channel only to `withdrawn`.
- **Approvals.** The approval routes admit every permission an approval kind needs
  (`x-rsh-access` lists them); `Approvals::authorise` then requires the kind's own. The
  contract's `x-rsh-approval-permissions` maps each kind to it, from `ApprovalKind::permission`,
  which is what `authorise` reads. An approved request executed after its adapter was removed
  answers `501` and ends as `failed`; `approveValidityCheck` refuses before deciding, so the
  check stays pending.
- **Assistant.** The `assist` operations are audited per call (`sensitive_read`), cover at
  most 90 days (without `from`, the 90 days before `to` or now), answer JSON pages only (no
  `format=csv|jsonl`), and answer an empty activity for an unknown subject (no `not_found`).
- **Sessions.** `open_case` stores the case in the cases module (session attached);
  `block_source` publishes to the oldest active internal blocking feed through the sharing
  engine (`no_feed` without one); the guard reads the sharing allow-list (`network` entries,
  and `domain` entries that hold an address) and the known scanners.

## Tests

One binary: `cargo test --test it` (one file: `cargo test --test it mod_actors::`; the store
copy: `cargo test --test it store::`). Every suite runs twice, on the in-memory ports and under
`store::` on the `rsh-store` adapters over `rsh-store`'s in-memory doubles, with the audit
chain verified by `verify_audit` after each test (a few suites about the binary, delivery and
feeds run once). `store::adapters` holds the adapter-only
tests (search equals the in-memory evaluator, hostile fields, values and cursors, transactional
audit, secrets at rest, the download rule on buckets, readiness). `store::docker` runs against
real PostgreSQL and RustFS (local images by digest, ephemeral ports, containers removed; skipped
without Docker, without the image, or with `RSH_API_SKIP_DOCKER`); the ClickHouse tests are
opt-in (`RSH_API_DOCKER_CLICKHOUSE=1`, about 1 GB; the server takes the Docker daemon's limit
of open files when it may not have 262144). Docker tests hold one lock: one stack at
a time. `persistence_docker` uploads a signed release and an inventory import to one server
and reads them from a second one with its own connections, on PostgreSQL and RustFS.
`rules_lint` gives the exported detection rules to Suricata and YARA, each in a
container without network, under the same skip rules (what it shows: the detection module's
README).

**The end-to-end proof** (`pipeline::`): a farm stream (a brute force with a honeytoken
presented as a password and a hostile user name, a second source reusing a password, an
exploit request and a dropped script whose bytes are in the artifacts bucket, a known then a
novel request, an internal decoy) goes through the bus and the `rsh-workers` pipeline into the
stores; the API's HTTP surface then serves sessions, alerts, actors, campaigns, credential
attempts, artifacts, trips, the overview and the live feed, and every module agrees (ids,
counts, sessions, sources, decoys). Between two phases an analyst acknowledges an alert; the
pipeline's later update keeps it, and the analyst's fields survive the pipeline closing it.
Hostile strings (quotes, comment sequences, `$$`, `LIKE` wildcards, forged cursors, hostile
sorts) go through every list's filter, sort and cursor as data. Canaries: no captured password,
honeytoken, API key or store credential in any response, row, event, document, audit record,
log line or (real run) the databases' own dumps.
`farm_to_api_on_the_doubles` always runs; `farm_to_api_on_real_backends` runs NATS JetStream,
ClickHouse, PostgreSQL and RustFS in containers when the images are present locally. The
dependency is one way: `rsh-api` dev-depends on `rsh-workers` and `rsh-bus`.

## Verified vs assumed

Verified in tests: the matrix matches docs/05 §4; every route answers every role as the matrix
says, on both backends; responses validate against the declared schemas; the contract parses
as OpenAPI 3.1; PostgreSQL migration, writes, audit chain and S3 round trips (Docker test).
Ran on real servers on 2026-12-16: the end-to-end proof on NATS 2.12 JetStream (the local
`nats:2.12-alpine`; the dev pin 2.15.3 is not present), ClickHouse 26.8, PostgreSQL 18.7 and
RustFS 1.0.7 (images by digest), and the opt-in ClickHouse session search (24 sessions, every
query of the list language, two sorts: same ids as the in-memory evaluator).
`tests/it/persistence_docker.rs` (2026-12-23, PostgreSQL 18.7 and RustFS 1.0.7): the profile
registry and the stored asset inventory are read back by a second server; the release is
`rsh-profile`'s fictional fixture, the inventory invented.
Operations (2026-12-24, ClickHouse 26.8, PostgreSQL 18.7, RustFS 1.0.7; synthetic events):
fleet health over ClickHouse, decoy and sensor sessions in progress included
(`clickhouse_health_is_what_the_sessions_and_node_reports_say`), and `SIGTERM` to the server
binary with a retention delete under way (`sigterm_during_a_retention_pass_on_real_stores`).
PDF reports with characters beyond WinAnsi were read with Poppler 24 (`pdffonts`,
`pdftotext`, `pdftoppm`): the subset is embedded with a Unicode map and the text extracts as
written. The honeypot tags, the SIEM intake, the delivery alerts and what TAXII serves are
tested on the doubles and local receivers only: no SIEM, scanner feed or third-party TAXII
client.

The miss queue (`tests/it/miss_queue.rs`, 2026-12-23): farm events through the workers to
`listMisses`, `replayMiss` and `closeMiss`, on the double and on PostgreSQL 18.7. No lab worker
ran the queued replay.

Assumed: Dex's token shape (`deploy/dev/dex/config.yaml`); the console's paths; example values;
the confidence (90) of an analyst-blocked address; the workers' illustrative alert rules and
cluster descriptor (fixtures written from memory) in the proof.

## Known gaps

- Exploits: titles and affected version ranges come from the vulnerability packs of the profile
  registry, which holds what the latest uploaded releases declare. Detection rules of a
  vulnerability come from rule drafts only, not from a deployed rule repository. The server has
  no setting for the release keys it trusts, so a signature reads `unverified` unless the
  embedding program gives a `BundleTrust`.
- Novelty: verdicts are written for the engine to the `novelty_verdicts` actor-state namespace
  in `rsh_novelty::Verdict` form (PostgreSQL stores only); the workers' novelty stage reads it.
  Example bytes are rebuilt from the highest-scoring report's event (bounded to 64 KiB).
- Exposure correlation: versions are compared part by part; a vendor's own build notation
  that the parser does not know reads `unknown_suffix` rather than being guessed, and backported
  fixes of a distribution are not detected (an affected upstream version stays `affected`, or
  `version_unknown` for an exact build). A sample of the certain orderings agrees with
  `dpkg --compare-versions` (1.22.6) except for a `-rc1` suffix, read here as a pre-release where
  `dpkg` reads a revision, and for trailing zeros, which `dpkg` counts (`7.0.0` above `7.0`, and
  `7.0.0~rc1` above `7.0~rc1`) and this does not; `rpm` was not compared. Uploaded
  inventories do not publish `estate_exposure`, so the alert stage does not see them.
- Still on in-memory ports, answering `not_configured` or "unknown": fleet telemetry without the
  stores, and every capability listed above without a setting.
- Fleet health on the stores (`backend::fleet_telemetry`): the counts of a decoy are those of
  the hourly roll-up over the last 24 hours, to the hour, our own tooling left out;
  `degraded_answers_24h` counts events answered by a class rule; the last session is looked for
  over 90 days. A sensor shows its last kill-list report as an error unless it is `applied`;
  what a farm node said of its kill list is shown while it is less than 20 minutes old.
  A sensor's applied generation and sessions in progress are known only when it sends the
  headers above, which no service of this repository does yet. More than 100 000 open and close
  events in an hour are not counted, and the view then says nothing of sessions.
- Honeypot tags come from people and imports only: no search engine or scanner is asked.
- Production sightings need `detection.write`: there is no narrower credential for a SIEM.
- Retention: the bucket rules, the delete statements, the references table and the removal of
  old TTL rules are tested in `rsh-store` against RustFS 1.0.7 and ClickHouse 26.8.
  Recordings are tested on the doubles; their tables and the re-upload marker on PostgreSQL
  and RustFS in `rsh-store`. Farm, workers and API have not been run together. The API's
  adapter is tested on the in-memory doubles (shutdown in the middle of a pass included), the
  server binary with a `SIGTERM` during a pass on PostgreSQL, ClickHouse and RustFS (it stops
  the delete, records and audits what went, and exits within 10 s), and three tests on
  ClickHouse 26.8
  (`RSH_API_DOCKER_CLICKHOUSE=1`): an upgrade with rules and a delete under way lose nothing
  held, a paused server makes a hold answer 503, and a shorter period is counted first. Not
  tried: AWS S3, a replicated ClickHouse (`system.mutations` and `system.merges` are read on one
  server). A pass gives up on a delete it cannot stop only when ClickHouse has not answered for a
  whole lease; the next protection stops it before it answers. The events a shorter period
  deletes go with the second pass after the change.
- Farm nodes get personas and uploaded profile releases (`canary` and `fleet` versions)
  through the signed node catalogue (`fleet` module), with the generated worlds those personas
  take content from. TLS personas, certificates and service descriptors stay the nodes' own
  files. A release must be signed by a key the node
  pins unless the node is configured not to require it.
- A deleted or retired farm node is told to stop before its credential is revoked, and the
  signed documents of a farm node name it: **upgrade farm nodes before the control plane**,
  set each node's `node.name` to its name here, then look at fleet health for nodes that
  refuse their documents (`fleet` module README).
- `enforced` of routes, windows, suppressions and known scanners rests on the time the engines
  last confirmed that what they run is what the store holds (their report carries no per-record
  revision), not on each record being named. A suppression whose filter covers no rule of the
  engines' packs still reads enforced.
- A kill switch notification is `delivered` when the receiver accepted it: nothing says that
  anyone read it.
- `include_internals` of a disclosure is authorised when it is asked for, and not again. A
  report schedule is checked at every run, against what its author's token last showed on a
  reports route (no directory of people exists; reports module README).
- The opsec filter reads a text as `rsh_publish::spellings::Reading::read` does: defanged,
  escaped (three levels), UTF-16LE, reverse-DNS and numeric spellings; base64 (both alphabets,
  broken over lines), hexadecimal and gzip bodies (every member, and what follows one), three
  deep. What the reader says it could not read is withheld (a body of more than 1 MiB once
  expanded, more than 8 MiB of readings of one string, gzip members nested deeper), and so is
  what one document would have to be read past 16 MiB of readings plus 16 bytes for each of
  its own, what is expanded counting whether or not anything readable comes out. A declared
  string or decoy address split over two strings of one object or array is found (encoded and
  cut in the middle of the encoding only when the two stand side by side or the object has at
  most eight strings), but not when the first half is base64 of its own. It does not read
  deflate or chunked gzip bodies, base64 nested more than three deep, a value split over three
  fields or over two objects, or a password-protected archive. With a protected network wider
  than `/24`, an address of it written as one number or with fewer than four stays
  (rsh-publish README, "Wide networks"). Protected names and single addresses (every decoy's)
  are looked up by binary search, not one by one; a wider network declared by the operator is
  compared with each address of a text. Comparing up
  to 24 strings of one object or array with each other is not counted in the reading budget:
  many small arrays of short strings can cost some seconds per 100 kB. Disclosure packages,
  the values of a CTI share and reports (but not a report's title and subject) are scrubbed on a
  blocking thread, each on one reading budget.
- The library default title of MISP events is still `RSHoney feed` (`rsh-publish`); no program
  shipped here renders MISP events. `getAuthConfig` shows the prefixes of the platform's
  credentials whatever `neutral_public` says.
- Back-tests: see the detection module (the alert stage's derived view is not rebuilt).
- Lab: the store adapters hold the job queue and results (`backend/lab.rs`, module
  `profiles::lab`); they need `rsh-lab serve` with a lab worker key. The server sweeps the
  queue every 30 s.
- Misses: only HTTP requests become miss records, and the workers do not yet fill
  `request.form` and `request.truncated` (the API then reads an `HTTP/2` or `HTTP/3` request with
  no digest as rebuilt). A purge needs a server that applies retention.
- Campaigns: `merged_into` is read from the tag the workers write on the absorbed row; a
  campaign absorbed before they wrote it, or never written as a row, has none. The shapes were
  compared by reading the two crates, not by running workers and API together.
- Sessions: custody records verify seals only against the keys of `[evidence]
  recorder_keys_file`.
- Actor merge, split and pins are queued for the clustering engine (`cluster_ops`, `202` and
  `getClusterOperation`) only on a deployment with the PostgreSQL stores; the in-memory store
  backend still refuses them. The expected cluster revision is sent only when the actor row
  carries a `cluster_revision:<n>` tag (written by the workers' store sink; `null` until then).
  The engine's operation id (`engine_operation`) and the undo of a queued request depend on the
  workers reporting the applied operation in the request's `detail`.
- Artifacts: names and channels are read from `rshoney.file` events from a day before the first
  sighting on (at most 500 events for a page, 20 000 for a list; with no sighting after the first,
  looked for over two years). A list matches events on `file.hash.sha256` only. A list counts
  sightings from at most 20 000 session rows.
- A list gives no `total` (`null`) when its scan stopped at its bound.
- Actor, campaign and alert lists pushed down to the store count their matches for `total`.
  Session and trip lists answered by the store's own page give `total: null`. Session
  lists read the ClickHouse roll-up first when the query is a newest-first page over the window
  with at most an address and a time range; anything else, an empty roll-up or a roll-up error
  falls back to the rows and then the events.
- Reports: the content is gathered when the report is requested (the overview's computation,
  the clustering engine, the exploit statistics and exposure correlation, the trip store, the
  feeds) and laid out as HTML, Markdown, JSON or PDF (`pdf-writer`, at most 500 pages:
  standard Helvetica for WinAnsi, and for other characters an embedded subset of DejaVu Sans,
  `src/modules/reports/fonts/`, with its licence; what that font lacks, CJK and emoji among
  them, and invisible characters print as their code point, `<U+4E2D>`; right-to-left and
  shaped scripts are set left to right, unshaped). The
  stored output is classified `recording` by the object catalogue (it lives in the captures
  bucket), not `package`; the in-memory renderer keeps its output out of the object store.
- TAXII was tested with this repository's validator and server code, not with a third-party
  client.
- Delivery was tested against local receivers only: no chat, mail or ticketing product.
- `/metrics` needs `admin.manage` (the binary has a single listener); it serves the API's
  counters, and the bus section appears only when a `rsh_bus::BusMetrics` is injected.
- Hunt queries (`buildHuntQuery`) give KQL and Lucene over ECS fields for a session, an artifact
  or a directory match; the SIEM is not queried from the API.
- Share destinations list `[[sharing.destinations]]`; `connector_configured` is false while the
  CTI connector is the disabled one.
- Artifact sharing through `shareArtifact` stays one-person (an established partner is its own
  approval); a two-person share goes through `createApproval` (`artifact.sharing`). A request
  rejected through the generic approval routes closes a validity check or a gate override the
  first time it is read (`system:approvals` in the audit trail); feeds and disclosures stay
  pending until they expire.
- Disclosure packages: `rsh-publish`'s own `manifest.json` inside the archive marks no file
  `redacted` (the API's manifest does, as the API scrubbed the texts before packaging).
- The world engine regenerates the world to check it (deterministic, bounded by the
  specification's limits) rather than reading the frozen output back.
- Honeytokens of a world (`modules::world` README): `checkWorld` regenerates without tokens and
  still warns about unfilled slots; a decoy that comes to use a world by a change of its own
  persona is tied to the tokens at the next publication or generation; tokens of slots a changed
  definition no longer has stay active; content built by an outside builder is filled by it.
