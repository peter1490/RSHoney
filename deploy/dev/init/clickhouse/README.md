# ClickHouse init SQL (development stack)

The SQL in this directory is generated from `crates/rsh-store`
(`src/sqlfiles.rs`): change it there. This README only describes how the files
are applied.

- Every `*.sql` file here is executed by the ClickHouse image entrypoint, in
  lexical order, **once**: when the `clickhouse-data` volume is empty (first
  `just dev-up`, or after `just dev-reset`). `*.sh` files are sourced the same
  way. Other files, including this README, are ignored.
- The statements run as `CLICKHOUSE_USER` against `CLICKHOUSE_DB`
  (deploy/dev/.env.example). That user has access management enabled, so
  `CREATE USER`, `CREATE ROLE` and `GRANT` work.
- `just dev-migrate` re-applies every `*.sql` file to a running stack. Write
  statements so they can run twice (`CREATE TABLE IF NOT EXISTS`,
  `CREATE ... OR REPLACE`, `ALTER ... ADD COLUMN IF NOT EXISTS`).
- Name files with a sortable prefix: `0001_events.sql`, `0002_sessions.sql`.
- No secrets in DDL. Passwords for additional users come from the
  environment in a `*.sh` file, or are set by the application.
