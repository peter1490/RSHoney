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

### 2026-12-23: tool sessions, settings, transactions, lexer, cursors, replication, limits, families

Same image on an x86_64 Linux host. Every capture ran on a fresh install (`lab/down.sh`,
`lab/up.sh`), so nothing below depends on what an earlier session left. `lab_probe run` (3
repetitions unless said) and `lab_probe fixture` (no unstable repetition) wrote the
transcripts. Raw captures were not committed.

- `tool-*` in `scenarios.yaml` (1 repetition: the sessions create and drop objects): the
  statements `psql` 18 sends for the `\d` family and `\l`, `\du`, `\dn`, `\df`, `\dx`, those
  of `pg_dump` and `pg_dumpall` 18 and of `sqlmap --direct` (each tool run in a container
  against the reference with `log_statement = all`, the statements read from the server log),
  the statements of Metasploit's PostgreSQL modules as written in their source, and a list of
  post-login statements (reconnaissance, `COPY … FROM PROGRAM`, large objects, server files,
  `CREATE FUNCTION`, `DO`, roles, databases, `ALTER SYSTEM`, ransom statements).
- `tx-*`, `guc-*`, `lex-*`, `cur-*` in `scenarios.yaml`: transaction options and what they
  refuse, `SET` / `SHOW` of values of every type and startup-packet values, unterminated and
  truncated statements, `pg_cursors` and `WHERE CURRENT OF`.
- `pg_settings_types.txt`: `name|vartype|unit|min|max|enumvals|context|boot_val` of
  `pg_settings` in `northwind`.
- `setting_values.yaml`: what `pg_settings` does not list, probed with `DO` blocks that `SET` a
  candidate and `RAISE` what `current_setting` shows (hidden enum spellings), and `SELECT`s of
  `pg_timezone_names`, `pg_ts_config`, `pg_am` and `pg_tablespace`; client encoding names from
  the same probe.
- `replication-scenarios.yaml` / `replication-transcripts.json`: with `host replication all all
  scram-sha-256` added to `pg_hba.conf` (and reloaded). Masked: the system identifier and the
  WAL position, which differ per install and over time.
- `connection-limits.yaml` / `connection-limits-transcripts.json`: with 100 `psql` sessions
  held in `pg_sleep` inside the container, then with 97 (one more slot for the probe makes 98).
- `binary-types.json`: `tsvector`, `tsquery`, `xml[]`, `reg*` and snapshot values added, the
  same command as before. A `tsquery` whose text form loses its nesting (`a | (b | c)` prints
  as `'a' | 'b' | 'c'`) is left out: no converter from the text can give its bytes.
- `families-scenarios.yaml`: one statement of each family of `generalise.yaml`, as `postgres`
  and as `reporting`. `families-probe.yaml`: the same families with other names, not used by
  `derive`. Its first two comparisons with the engine showed differences (paths under `/root`,
  an untrusted language extension and its trusted twin), and the families were changed for them:
  the set is a regression check, not an independent measure of the families.

`derive` for this directory (the last two pairs add nothing but their own exchanges):

```sh
lab_probe derive --scenarios $F/scenarios.yaml --in $F/reference-transcripts.json \
    --scenarios $F/replication-scenarios.yaml --in $F/replication-transcripts.json \
    --scenarios $F/families-scenarios.yaml --in $F/families-transcripts.json \
    --families $F/generalise.yaml --contexts $F/pg_settings.txt \
    --types $F/pg_settings_types.txt --values $F/setting_values.yaml \
    --persona $F/persona.yaml --exchanges $F/exchanges.yaml
```

Differences from the earlier captures that come from the host, not the server: `version()`
names x86_64 (masked in the new sessions, `observed` keeps the arm64 text the persona
serves). The SCRAM verifiers that `pg_authid` shows are salted at each install; the
`tool-*` transcripts keep those of their capture.

### 2026-12-24: server files, parameter values, refusals, cursors, replication by database

Same image on an x86_64 Linux host. `lab_probe run` (3 repetitions, none unstable) and
`lab_probe fixture` wrote the transcripts. Raw captures were not committed.

| UTC | Install | Captured |
|---|---|---|
| 06:07 | fresh | 23 scenarios of `gaps-scenarios.yaml`: `lex-valid`, `guc-nospace`, `tx-*`, `ext-*`, `cur-*`, `syntax-truncated-*`, `guc-checks`, `guc-long-application-name*`, `guc-timezone-offsets` |
| 06:17 | fresh, with the `pg_hba.conf` line `host replication all all scram-sha-256` | `repl-physical-dbname` (appended to `replication-transcripts.json`) |
| 06:20 | fresh | `server-files-scenarios.yaml` |
| 06:25 to 06:45 | the 06:20 one, after session-level probes (`SET`, `SHOW`, `SELECT`) | `guc-seed-and-zones`, `cur-scrollability` (again, with more queries), `guc-value-limits`, `guc-value-grammar` |
| 06:49 | fresh | check: all of `gaps-scenarios.yaml` again gave the checked-in transcripts; `server-files-scenarios.yaml` differed only in `postmaster.pid` (start time and shared memory ids) |

- `server-files-scenarios.yaml`: what a superuser and `reporting` get from `pg_read_file`,
  `pg_read_binary_file`, `pg_ls_dir` and `lo_import`. `/proc`, `/sys`, `/etc/resolv.conf`,
  `/etc/mtab` and the listing of `/lib` are left out, because what they hold is the capture
  host's.
- `repl-physical-dbname`: the startup packet of `pg_receivewal` and `pg_basebackup` 18.7
  (`user`, `database=replication`, `replication=true`, `application_name`), which the server
  log showed with `log_replication_commands = on`, and the commands they send first.
- `guc-*`: the accepted values and errors behind the `check` entries added to
  `setting_values.yaml` (limits, list elements, keywords, truncation) and to the `seed` setting
  in `persona.yaml`. `guc-value-grammar` also selects the reserved words of
  `pg_get_keywords()`, which `derive` copies to `session.reserved_words`.
- `cur-scrollability`: which queries make a cursor that can go back without `SCROLL`.
- `binary-types.json`: dates and timestamps before year 1 and past year 9999, and the numeric
  infinities, with the same command as before.
- The `version()` answer in `cur-scrollability` is masked, `observed` keeping the arm64 text.

`derive` for this directory, with these sessions:

```sh
lab_probe derive --scenarios $F/scenarios.yaml --in $F/reference-transcripts.json \
    --scenarios $F/replication-scenarios.yaml --in $F/replication-transcripts.json \
    --scenarios $F/families-scenarios.yaml --in $F/families-transcripts.json \
    --scenarios $F/server-files-scenarios.yaml --in $F/server-files-transcripts.json \
    --scenarios $F/gaps-scenarios.yaml --in $F/gaps-transcripts.json \
    --families $F/generalise.yaml --contexts $F/pg_settings.txt \
    --types $F/pg_settings_types.txt --values $F/setting_values.yaml \
    --persona $F/persona.yaml --exchanges $F/exchanges.yaml
```

It builds the `server_files` section of `exchanges.yaml` from the superuser's file calls, and
drops the exchanges that section answers the same way.

### 2026-12-24, later: both roles, session details

Same image on an x86_64 Linux host. Every capture ran on a fresh install; `lab_probe run` (2
repetitions on two installs, none unstable) and `lab_probe fixture` wrote the transcripts. Raw
captures were not committed.

| UTC | Captured |
|---|---|
| 13:19 to 13:21 | `other-role-scenarios.yaml` |
| 13:25 to 13:51 | `session-scenarios.yaml`, a fresh install for each re-capture of a scenario |
| 13:43 | `file-limits-scenarios.yaml` |

**Both roles** (`other-role-scenarios.yaml` / `other-role-transcripts.json`, 609 scenarios).
Before, an answer recorded from one role was also given to the other: an ordinary role
succeeded in actions of a superuser. Every statement of the other files is here as the role
(`postgres` or `reporting`), in the database and in the block state that had not sent it: 567
as `reporting`, 35 as `postgres`, 7 chains for statements that need what an earlier one of
their session did. Each has its own connection; in a block it is `BEGIN`, the statement,
`ROLLBACK`. Masked: the object identifiers of temporary tables and of `lo_creat`, which differ
per install. The statements that change a password ran on an install of their own. The
answers name the lab network address of the server (`inet_server_addr`), as
`reference-transcripts.json` does.

**Session details** (`session-*`, `file-limits-*`): the answers behind the changes to `SHOW`,
`RESET`, `FETCH`, `MOVE`, lists, `AND CHAIN`, `RESET` of the transaction settings, positioned
statements, `E'…'` escapes, the file functions' length limit, long and special setting values,
statements that stop after their first words, and the startup `options`. Two sweeps, their
commands run with a small client as `postgres` on `northwind`, filled lists of `persona.yaml`:

- `list_settings`: `SET <name> TO 'a','b'` for every name of `pg_settings`; the list is those
  not answered `SET <name> takes only one argument`.
- `cursors.forward_only_views`: for each of the 145 views of `pg_catalog` and
  `information_schema`, `BEGIN; DECLARE c CURSOR FOR SELECT * FROM <view>; FETCH 1 FROM c;
  FETCH BACKWARD 1 FROM c; ROLLBACK`; the list is the 116 answered `55000`.

`AND CHAIN` out of a failed block was found to start a block with the default
characteristics (`session-chain-failed`), also for `SERIALIZABLE`, `READ ONLY` and
`DEFERRABLE` given to `BEGIN` or set with `SET TRANSACTION`.

`derive` for this directory, with all sessions that add exchanges or file facts. The
`session-*` files are only replayed: their answers depend on the steps before them.
`other-role` comes last, so that an answer recorded before stays the first.

```sh
lab_probe derive --scenarios $F/scenarios.yaml --in $F/reference-transcripts.json \
    --scenarios $F/replication-scenarios.yaml --in $F/replication-transcripts.json \
    --scenarios $F/families-scenarios.yaml --in $F/families-transcripts.json \
    --scenarios $F/server-files-scenarios.yaml --in $F/server-files-transcripts.json \
    --scenarios $F/gaps-scenarios.yaml --in $F/gaps-transcripts.json \
    --scenarios $F/file-limits-scenarios.yaml --in $F/file-limits-transcripts.json \
    --scenarios $F/other-role-scenarios.yaml --in $F/other-role-transcripts.json \
    --families $F/generalise.yaml --contexts $F/pg_settings.txt \
    --types $F/pg_settings_types.txt --values $F/setting_values.yaml \
    --persona $F/persona.yaml --exchanges $F/exchanges.yaml
```

Where the two roles were answered differently, `derive` conditions the exchange on the current
role's `is_superuser`, and further on database, block state or connection while one condition
would still cover a context that was answered otherwise. The families are conditioned the same
way, except those marked `self_only` in `generalise.yaml` (statements about the role itself).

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
lab_probe derive …   # see "both roles, session details" above for the full argument list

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
- the masks each scenario names in its file (`[masked]`, with the `observed` text);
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
  with `when.settings.is_superuser` where superusers and other roles were answered differently
  (see "Both roles").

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
- `generalise.yaml`: which statements a captured answer stands for is judgement; the answers
  are captured, the families are not evidence.
- `server_files`: `lo_import` without an object identifier answers the one captured, each
  time (the reference takes a new one). Which names are absent from a listed directory is taken
  from its listing at capture.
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
- Cursors: `WITH HOLD` across `ROLLBACK` of the declaring block and `FETCH` on a cursor whose
  query failed were not probed. `cursors.current_of.indexed` holds for a table never analysed.
  The rule for going back without `SCROLL` generalises the queries of `cur-scrollability` to
  others by their words; `forward_only_views` was read with `SELECT *` alone, and a query with
  an `ORDER BY` over one of them is taken to sort, so to go back.
- A superuser role other than `postgres` and an ordinary role other than `reporting` are
  answered as these two were.
- `ignored_above` of the TCP keepalive parameters is the Linux limit the capture showed, and
  `zero_default` shows the capture host's defaults.
- `SHOW` of a superuser-only setting through the extended protocol, and settings that
  `SHOW ALL` never lists (other than `is_superuser`, `session_authorization`, `role`): not
  probed.
