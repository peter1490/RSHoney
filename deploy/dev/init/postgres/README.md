# PostgreSQL init SQL (development stack)

The SQL in this directory is generated from `crates/rsh-store`
(`src/sqlfiles.rs`): change it there. This README only describes how the files
are applied.

- Every `*.sql`, `*.sql.gz` and `*.sh` file here is run by the PostgreSQL image
  entrypoint, in lexical order, **once**: when the `postgres-data` volume is
  empty (first `just dev-up`, or after `just dev-reset`). Other files,
  including this README, are ignored.
- The statements run as `POSTGRES_USER` (a superuser in development) in
  `POSTGRES_DB` (deploy/dev/.env.example), with `ON_ERROR_STOP`.
- `just dev-migrate` re-applies every `*.sql` file to a running stack with
  `psql -v ON_ERROR_STOP=1`. Write statements so they can run twice
  (`CREATE TABLE IF NOT EXISTS`, `CREATE OR REPLACE`, guarded `DO` blocks), or
  move to a migration tool (sqlx migrations) and keep this directory for
  bootstrap only (extensions, roles, schemas).
- Name files with a sortable prefix: `0001_schema.sql`, `0002_fleet.sql`.
- No secrets in DDL.
