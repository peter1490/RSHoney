# rsh-api — control-plane API

The HTTP API behind the console, the command line, automation and the nodes' desired-state
pull (docs/05). Nothing is console-only. Authorization, audit and input handling are the core.

Status: all 19 modules are implemented (245 operations, no contract-only operation). The
service runs on real storage through `rsh-store`: PostgreSQL (state and the hash-chained audit
log), ClickHouse (events and sessions) and S3 (objects). Every suite runs on both the in-memory
ports and the `rsh-store` adapters. See [`MODULES.md`](MODULES.md) for how a module is built.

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
| `EventSessionStore` (`sessions.rs`) | `EventStore` | Session search, detail and export. The list language is translated to the typed `Filter` (a superset), then evaluated exactly in memory; never SQL text. Bounded by `BackendLimits` and `QueryLimits`. Severity is the highest `rshoney.alert.severity`. |
| `BucketObjects`, `ObjectIndex`, `StoreObjectCatalog` (`objects.rs`) | S3 buckets (captures, artifacts, samples, profiles) and the `objects` table | The download rule (catalogued captures and samples never leave as files) holds on S3. |
| `ReadinessProbe` | every store's `health()` | `/readyz` lists `state_store`, `events_store`, `objects_*`. |

**Generic form.** Entities stored as documents (settings rows) rather than typed rows: every
collection except API keys, named grants and approvals. Some have no table in `rsh-store`
(allow-list entries, archive jobs, backups, campaign templates, corpora, detection jobs,
disclosures, rule drafts, evidence exports, gate overrides, kill switches, misses, node
credentials, placements, reports and schedules, retention and SSO settings, artifact shares,
validity checks, webhooks, world checks, farm nodes, known scanners, twin pools, worlds, alert
rules, licences, maintenance windows, notification routes, pins). Others have a table whose
projection is not written yet (alerts, cases and items, decoys, sensors, personas, profile
versions, feeds and published indicators, integrations, saved searches, suppressions,
honeytokens, desired-state documents).

## The binary

```
rsh-api [--config FILE] [--check] [--migrate] [--dev-memory-stores] [--listen ADDR]
```

The configuration comes from a TOML file (`--config` or `RSH_API_CONFIG`; at most 1 MiB, unknown
keys refused), then the environment, then flags. Variables: `RSH_API_LISTEN` (default
`127.0.0.1:8081`), `RSH_API_CORS_ORIGINS`, `RSH_API_HSTS`, `RSH_API_MAX_BODY_BYTES`,
`RSH_API_REQUEST_TIMEOUT_SECS`, `RSH_LOG_FORMAT`, `RSH_OIDC_ISSUER`, `RSH_OIDC_AUDIENCE`,
`RSH_OIDC_GROUPS_CLAIM`, `RSH_OIDC_ROLE_MAP`, `RSH_API_DEV_MEMORY_STORES`, and the store
variables of `deploy/dev/README.md` (`RSH_DATABASE_URL`, `RSH_CLICKHOUSE_URL`,
`RSH_CLICKHOUSE_DATABASE`, `RSH_CLICKHOUSE_USER`, `RSH_CLICKHOUSE_PASSWORD`, `RSH_S3_ENDPOINT`,
`RSH_S3_REGION`, `RSH_S3_ACCESS_KEY_ID`, `RSH_S3_SECRET_ACCESS_KEY`). The three secrets can be
read from files (`RSH_DATABASE_URL_FILE`, `RSH_CLICKHOUSE_PASSWORD_FILE`,
`RSH_S3_SECRET_ACCESS_KEY_FILE`, or `[secrets]`); empty files are refused; secrets print as
`[redacted]` and never appear in `Debug`.

Sections: `[api]`, `[oidc]` (`issuer` https, or http to a loopback host; `audience`,
`groups_claim`, `role_map`), `[stores]` (`rsh-store`'s `StoreConfig`), `[secrets]`, `[limits]`
(adapter bounds), `[dev]`, `[[sharing.destinations]]` (established partners: `id`, `name`,
`kind`, `approved_by`, `approved_at`, `reference`, `allows_samples`, `max_tlp`; none by
default), `[validity]` (`enabled`, `request_ttl_secs`, `max_ttl_secs`, `[validity.approval]`
with `approver`, `approved_at`, `reference`; off by default, refused on without an approval).

- `--check` validates the configuration, prints it redacted and probes the stores and the
  identity provider; it opens nothing for writing. Exit 1 on a failed probe, 2 on bad config.
- `--migrate` applies the store schemas and exits. Serving never migrates; it refuses a
  reachable store whose schema is not current.
- Without a store configuration the binary refuses to start, unless `--dev-memory-stores`
  (or `RSH_API_DEV_MEMORY_STORES=1`) asks for `rsh-store`'s in-memory doubles, which it logs.
- `/healthz` is liveness; `/readyz` reflects the identity provider, the audit log and every
  store's `health()`. SIGINT/SIGTERM drain connections within `shutdown_grace`.

## Public API

```rust
let backend = Arc::new(StoreBackend::new(state, events, query_limits, buckets, env.clone(), limits));
let app: App = backend.install(ApiBuilder::new(env, config))
    .with_oidc(oidc)
    .with_port::<ShareSettings>(Arc::new(partners))   // any port; defaults otherwise
    .build()?;                                         // BuildError on clashing schema names
rsh_api::server::serve(listener, app.router(), &config, shutdown).await?;
rsh_api::deploy::{DeployConfig, OpenStores}            // configuration and store opening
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
- **Profiles.** A version is registered in `development`; `canary` and `fleet` are reached
  only through `promoteProfileVersion` (fidelity gate, two-person override); replacement
  changes the channel only to `withdrawn`.
- **Sessions.** `open_case` stores the case in the cases module (session attached);
  `block_source` publishes to the oldest active internal blocking feed through the sharing
  engine (`no_feed` without one); the guard reads the sharing allow-list and known scanners.

## Tests

One binary: `cargo test --test it` (one file: `cargo test --test it mod_actors::`; the store
copy: `cargo test --test it store::`). Every suite runs twice, on the in-memory ports and under
`store::` on the `rsh-store` adapters over `rsh-store`'s in-memory doubles, with the audit
chain verified by `verify_audit` after each test. `store::adapters` holds the adapter-only
tests (search equals the in-memory evaluator, hostile fields, values and cursors, transactional
audit, secrets at rest, the download rule on buckets, readiness). `store::docker` runs against
real PostgreSQL and RustFS (local images by digest, ephemeral ports, containers removed; skipped
without Docker, without the image, or with `RSH_API_SKIP_DOCKER`); the ClickHouse test is
opt-in (`RSH_API_DOCKER_CLICKHOUSE=1`, about 1 GB).

## Verified vs assumed

Verified in tests: the matrix matches docs/05 §4; every route answers every role as the matrix
says, on both backends; responses validate against the declared schemas; the contract parses
as OpenAPI 3.1; PostgreSQL migration, writes, audit chain and S3 round trips (Docker test).

Assumed: Dex's token shape (`deploy/dev/dex/config.yaml`); the console's paths; example values;
the confidence (90) of an analyst-blocked address; the ClickHouse session search on a real
server (the opt-in test has not run on this machine).

## Known gaps

- Projections for the entities listed under "Generic form" that have an `rsh-store` table.
- Aggregation and tail ports on `EventStore` are not wired; overview and live read through the
  session store and the live hub.
- Two-person flows still module-local (their kinds exist in `ApprovalKind`): credential
  validity checks, artifact sharing, profile gate overrides, external feed publication,
  disclosures.
- Library adapters (rsh-honeytoken, rsh-malware, rsh-world, rsh-publish) are not written; the
  in-memory ports stand in.
