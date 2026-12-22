# Provenance: captured-postgres-18.7

Everything an attacker can observe in `persona.yaml` and `exchanges.yaml` was read from the
answers of a real PostgreSQL server. This file says which server, when, how, and what is
still assumed.

## Reference

| | |
|---|---|
| Lab reference | `postgres-18.7`, variant A (`lab/refs/postgres-18.7`, `a/target.yaml`) |
| Image | `postgres:18.7-alpine3.25@sha256:160c9d77c84f677c94b26bd4756374f9e5a482a2d225b727776e4d8ad864bf58` |
| `SELECT version()` | `PostgreSQL 18.7 on aarch64-unknown-linux-musl, compiled by gcc (Alpine 15.2.0) 15.2.0, 64-bit` |
| Configuration | image defaults: `listen_addresses '*'`, pg_hba `host all all all scram-sha-256`, `ssl = off`, 100 connections |
| Roles, database | `postgres` (superuser, `LabPg-2026`), `reporting` (`reporting-2026`), database `northwind` (`initdb/10-northwind.sql`); fictional (Northwind Trading) |
| Network | reached through the lab gateway on `127.0.0.1:18160`; the server sees every client as `10.231.11.2` |
| Host | arm64, Docker Desktop (2026-12-16); x86_64 Linux, Docker Engine (2026-12-21) |

## Captures

Installs 0 to 4 on 2026-12-16, install 5 on 2026-12-22 (UTC). Each install is a fresh `lab/down.sh postgres-18.7; lab/up.sh
postgres-18.7`: a new data directory, so new SCRAM salts.

| Install | Up | Captured |
|---|---|---|
| 0 | 06:41 | `psql -E` catalogue queries (the `*-psql` scenario texts), `pg_settings.txt`, GSS token length probes `gss-0000*` / `gss-0001*`. Its corpus capture was discarded: a concurrent `ALTER ROLE` changed the salt mid-run. |
| 1 | 07:06 | corpus `lab/corpus/postgres`, 5 repetitions (300 runs, condition `immediate`) |
| 2 | 10:33 | corpus, 3 repetitions (180 runs, condition `persona-variant`); the first 88 scenarios of `scenarios.yaml`, 3 repetitions; the boundary probes (`startup-len-*`, `sync-len-*`, `p-len-*`, `q-len-*`, `repl-*`), 1 repetition; the too-many-connections probe |
| 3 | 10:57 | `postgres-transactions`, `nmap-*-startup`, `startup-proto-*-bad-layout`, 3 repetitions |
| 4 | 11:17 | real-client parity (`lab-tools.yaml`) and the live test: all 148 scenarios captured again, identical to `reference-transcripts.json` |
| 5 | 09:00 | message-type limit probes `msg-len-10001-*` (a message declaring 10 001 bytes after login, for each of the 13 frontend types), 1 repetition |

### 2026-12-21: cursors, roles, cancel, replication, GSSAPI, SASLprep, binary formats

Same image, on an x86_64 Linux host (`SELECT version()` then names x86_64; nothing below
depends on it). Fresh installs; nothing added to the reference survives `lab/down.sh`.

- `lab_probe run` (2 repetitions, no unstable ones) and `lab_probe fixture`: the scenarios
  `cursor-motion`, `cursor-errors`, `cursor-hold`, `cursor-binary`, `cursor-extended`,
  `cursor-no-scroll`, `cursor-zero`, `roles-superuser`, `roles-ordinary`,
  `settings-transaction` and `settings-startup-reset`. One step pair of
  `settings-transaction` is left out: `SET application_name = 'a'; SELEC 1` in one `Query`
  runs nothing on the reference, which parses the whole string first; the engine works
  statement by statement and would report the `SET`.
- "Replication": the line `host replication all all scram-sha-256` added to `pg_hba.conf`,
  then `replication=true` / `replication=database` logins as `postgres` and `reporting`, and on
  them: `IDENTIFY_SYSTEM`, `SHOW`, SQL, a `Parse`, a `FunctionCall`.
- "GSSAPI": the line `host all gssuser all gss` and a role `gssuser`; after
  `AuthenticationGSS`, `p` messages of 0 to 100000 bytes of junk, then a `Query` and a
  `Terminate` instead. The image has no keytab, so only failures are observable.
- "SASLprep": `CREATE ROLE prep LOGIN PASSWORD E'pa\u00ADss\u00A0w'`; SCRAM with the ASCII
  password `pass w` succeeds, with the unprepared bytes it fails.
- "Cancel": `CancelRequest` during `SELECT pg_sleep(5)`, simple and extended, inside and
  outside a transaction block, and while idle. A simple query gets its `RowDescription`
  before the error on the reference; the engine sends the error alone.
- Roles (`persona.yaml`, `roles.switching`): `SELECT oid, rolname, rolsuper, rolcanlogin,
  rolreplication FROM pg_roles ORDER BY oid` and `pg_auth_members`.
- `binary-types.json`: `SELECT '<input>'::<type>` over the extended protocol with result
  format 0 and 1.
- OAUTHBEARER: not captured. The image ships no OAuth validator library, so the server cannot
  be made to offer the mechanism.

Raw captures stay under `lab/out/rsh-proto-postgres/` (not committed). The checked-in
`reference-transcripts.json` holds the normalised transcripts only.

## Commands

From the repository root, the reference up (`lab/up.sh postgres-18.7`):

```sh
# Corpus captures and variability analysis
lab/out/bin/rsh-lab capture --corpus lab/corpus/postgres \
    --target lab/refs/postgres-18.7/a/target.yaml --reps 5 \
    --out lab/out/rsh-proto-postgres/captures --note "fresh install 1, nothing else running"
lab/out/bin/rsh-lab capture --corpus lab/corpus/postgres \
    --target lab/refs/postgres-18.7/a/target.yaml --reps 3 --condition persona-variant \
    --label reinstall --out lab/out/rsh-proto-postgres/captures --note "fresh install 2 ..."
lab/out/bin/rsh-lab analyze <capture 1> <capture 2> \
    --explain lab/out/rsh-proto-postgres/explain.yaml \
    --out lab/out/rsh-proto-postgres/analysis.json --report lab/out/rsh-proto-postgres/analysis.md

# Scenarios (crates/rsh-proto-postgres: cargo build --example lab_probe)
F=crates/rsh-proto-postgres/tests/fixtures/captured-postgres-18.7
lab_probe run --target 127.0.0.1:18160 --scenarios $F/scenarios.yaml --out ref.json --reps 3 [--only ID ...]
lab_probe fixture --scenarios $F/scenarios.yaml --in ref.json --out ref-fixture.json  # normalise; reports unstable repetitions
lab_probe derive --scenarios $F/scenarios.yaml --in $F/reference-transcripts.json \
    --contexts $F/pg_settings.txt --persona $F/persona.yaml --exchanges $F/exchanges.yaml

# pg_settings.txt (name|context|vartype|setting|unit)
docker exec -u postgres rshlab-postgres-18-7-db-1 psql -At -F'|' \
    -c "select name, context, vartype, setting, unit from pg_settings order by name" northwind

# Catalogue queries psql sends (the texts of the *-psql scenarios)
docker run --rm --name rsh-proto-postgres-psqlE --network rshlab-postgres-18-7_lab \
    -e PGPASSWORD=LabPg-2026 --entrypoint psql postgres@sha256:160c9d77... \
    "host=db port=5432 user=postgres dbname=northwind sslmode=disable" \
    -X -E -c '\l' -c '\dt' -c '\du' -c '\d' -c '\d shipments'
```

Too many connections: 100 connections sent a startup packet for `postgres` and were held at
the SASL challenge; the 101st received `FATAL 53300 sorry, too many clients already`
(`proc.c`, line 455, `InitProcess`).

`lab_probe derive` writes `exchanges.yaml` and the persona block between `# BEGIN GENERATED
SETTINGS` and `# END GENERATED SETTINGS`. Everything else in `persona.yaml` is written by hand
from the transcripts.

## Normalisation

`reference-transcripts.json` and the engine's transcripts are compared after masking only what
the reference itself varies between connections:

- the SCRAM server nonce, salt and server signature (replaced by `*`, same length);
- the process id and secret key of `BackendKeyData` (zero bytes, same length);
- the table OID of `cmd_exec` in `postgres-attack` (a new table per run): `[masked]`. Its value
  from install 2, repetition 1 (16404, the mask's `observed`) is what `derive` puts in the
  exchange.

Timings are recorded but not compared here; the corpus gate compares them.

## Where each value comes from

- `persona.yaml`: every hand-written value names, in a comment, the scenario or corpus probe
  that shows it. Generated settings: value from the defaults login's `ParameterStatus`
  (`login-default-db`) when reported, otherwise from the `SHOW ALL` of `postgres`; `set_error`,
  `startup_allowed`, `non_superuser_error` and `read_only` from the context in
  `pg_settings.txt`, confirmed for each context by `*-settings` and `startup-*-param`;
  `show_error` for the 24 settings that the `SHOW ALL` of `reporting` leaves out, confirmed by
  `reporting-show`.
- `exchanges.yaml`: each exchange is a statement of a scenario with the answer recorded for it,
  with `when.user` where the two roles were answered differently, or where only one role sent
  it and the other was answered by the settings.

## Timing

From the corpus captures (`response_us`, first byte after the last write; installs 1 and 2,
8 to 104 samples per class), against the engine in a container behind the same gateway image.
The corpus waits 1 s idle at the end of every probe except the nmap ones, which run back to
back:

- after an idle second, PostgreSQL answers a startup packet in 1.7 ms (p10) / 4.1 ms (median)
  / 6.2 ms (p90), and a GSSENCRequest in 4.2 ms (median); the engine answers both in about
  1.2 ms;
- an SSLRequest right after the nmap burst: 0.9 ms for both;
- in the nmap burst, PostgreSQL answers a startup packet in about 1.0 ms, the engine in
  1.3 to 1.6 ms.

The difference depends on idle time, not on the message, so no fixed delay reproduces both
cases. A 1–5 ms delay before the startup answer (whole-millisecond timers) was tried: it
overshot (login 5.0 ms against 3.4 ms) and was removed. Authentication results add no delay
(`auth_ok_ms`, `auth_failure_ms`, `query_ms` are 0), as on the reference.

## Malformed messages

Read on 2026-12-22 from the same image (`postgres@sha256:160c9d77…`, a fresh container) with a
raw client after a SCRAM login: a `Query` without its NUL (`invalid_string`), a `Query` with
bytes after it and a `Sync` with a body (`invalid_message_format`), an `Execute` and a
`FunctionCall` cut short (`insufficient_data`), and a second `Bind` to a named portal
(`portal_exists`). Each is an `ERROR` and the connection goes on.

## Not verified (assumed)

- A `Bind` whose formats do not match its parameters gets `invalid_message_format`; the
  reference has a text of its own (`bind message has 2 parameter formats but 1 parameters`), as
  it has for an unknown `Describe` or `Close` kind and for a result format other than 0 and 1.
- `no_hba_entry`, `mechanisms_tls`, `tls_server_end_point`: no rule of this persona reaches the
  first, and the reference has TLS off.
- `default_param_type` (25): an untyped `$n` in an unrecorded statement is a miss anyway.
- `pid_min`/`pid_max`: the reference's pids are small and sequential (4xx to 9xx were
  observed); the range is a heuristic.
- `miss`: the syntax-error answer is the reference's answer to an unknown leading word
  (`SELEC 1`). Any other unrecorded statement gets it too, which is wrong for valid SQL: those
  belong to a database twin.
- `scram_malformed`: only a wrong channel-binding flag was probed. PostgreSQL gives other
  details for other malformations, and the engine gives this one.
- The startup forms of `setting_invalid_list` and `setting_conflicting_keywords`, and
  `setting_permission_backend` for `SET` (a `SET` of these settings gets `setting_after_start`
  first): not probed.
- `engine_message_max` (1 MiB) is an engine bound. Larger messages within PostgreSQL's limits
  are read and discarded, then the connection is closed silently. The reference would run the
  statement.
- Role switching: memberships of roles other than the two lab accounts and `pg_monitor`,
  `SET ROLE` to a predefined role (`pg_database_owner` in particular) and the settings of a
  role other than `is_superuser` were not probed.
- Cursors: `WITH HOLD` across `ROLLBACK` of the declaring block, `FETCH` on a cursor whose
  query failed, and `pg_cursors` were not probed.
- `SHOW` of a superuser-only setting through the extended protocol, and settings that
  `SHOW ALL` never lists (other than `is_superuser`, `session_authorization`, `role`): not
  probed.
