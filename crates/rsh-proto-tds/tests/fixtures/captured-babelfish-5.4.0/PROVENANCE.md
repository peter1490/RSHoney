# Provenance: captured Babelfish for PostgreSQL 5.4.0 persona

What a TDS client of a real server saw, byte for byte, and the persona compiled from it. This
is Babelfish, not Microsoft SQL Server: SQL Server was not captured, because its images ask
for a licence to be accepted.

## Reference

| | |
|---|---|
| Lab reference | `babelfish-5.4.0`, variant a (`lab/refs/babelfish-5.4.0/`, target `a/target.yaml`) |
| Product | Babelfish for PostgreSQL 5.4.0 on PostgreSQL 17.7, started as the image documents it (single-db mode, no TLS) with the lab password |
| Image | `jonathanpotts/babelfishpg:BABEL_5_4_0__PG_17_7@sha256:ff2777cf3f4b43b7ede0a79504109dffe603face6f467cf82c8b218d899ea861`, a community build of the official release tarball (Dockerfile: github.com/jonathanpotts/docker-babelfishpg, MIT), Ubuntu 22.04.5, OpenSSL 3.0.2, linux/amd64 |
| TLS variants | the same image with `ssl=on` (`sql-tls`), and also `babelfishpg_tds.tds_ssl_encrypt=on` (`sql-tls-required`) |
| Clients | FreeTDS 1.3.17 (`tsql`, unixODBC), python-tds 1.16.0, impacket 0.12.0, nmap 7.95 (Debian trixie, `client/Dockerfile`), nmap 7.98 (`instrumentisto/nmap@sha256:96f6ed194519b62421a1a1c57809e65a7f94d2aa1c8c25676f247e5e148c0827`), go-sqlcmd 1.11.0 built from its Go module |
| Captured | 2026-12-23T22:33Z (scripted conversations), 22:40Z (client programs); 2026-12-24 (the groups `words`, `procedures`, `views`, `catalog_names`, `generic`, `rpc_statement`, `folding`, `tm`, `txn_errors`, `set_more`, `protocol`, and nmap 7.98; 13:19Z to 13:40Z: `procedures`, `rpc_catalog`, `serverproperty`, `savepoints`, `corners`, `procedure_forms`, `procedure_held`, `sweep_names`, `sweep_words` and the client program that asks the catalog; 16:58Z to 17:07Z: `refused_in_transaction`, `edges`, `sweep_relations`, on the instance `sql-tls` without TLS; 17:44Z onwards: `conditions`, on a fresh stack); x86_64 host |

`captures/versions.txt` holds the versions the run itself recorded.

## Commands

```sh
lab/refs/babelfish-5.4.0/capture/run.sh OUT            # fresh stack, every group, then down
cp OUT/*.json OUT/versions.txt captures/               # in this directory
python3 -B lab/refs/babelfish-5.4.0/capture/compile.py crates/rsh-proto-tds/tests/fixtures/captured-babelfish-5.4.0
```

The groups of 2026-12-24 were run one at a time (`probe.py OUT GROUP`) against a stack
started with `lab/up.sh`, so their transaction numbers and dates are later ones; the groups that
`compile.py` does not name in `SOURCES` (`generic`, `rpc_statement`, `savepoints`, `corners`,
`procedure_forms`, `procedure_held` among them) are held to the reference by the replay, not
compiled into recorded answers. `capture/names.py` lists the names the sweeps asked about.

`refused_in_transaction`, `edges` and `sweep_relations` were run with `PROBE_PLAIN=sql-tls`,
the second instance of the same image asked without TLS, after its database was seeded; their
conversations name that instance, and the replay answers them with `persona-tls.yaml`.

`conditions` asks every recorded request again, each on a connection of its own, after seeding:
in `master`, `northwind`, `tempdb` and `msdb` by TDS 7.4 on the instance `sql`, and in the
database it was recorded in by TDS 7.1, 7.2, 7.3A and 7.3B on the instance `sql-tls`.
`conditions.json` holds each request and each distinct answer once.

`probe.py` sends scripted conversations; `clients.py` runs the client programs through the
recording relay `relay.py`; `nmap_modern.py` is the relay of the nmap 7.98 run. `compile.py` writes `exchanges.yaml`, `persona-tls.yaml` and
`persona-tls-required.yaml` from `captures/` and `persona.yaml`; `persona.yaml` itself was
written by hand from the captures. Since this capture, `clients.py` only gained an
`UPSTREAM_PORT` variable for the replay against the engine.

The account is the lab's own (`babelfish_user`, fictional password); it appears in the bytes.
The database `northwind` and its table `dbo.shipments` are made by the group `seed`.

## Where each persona value comes from

| persona.yaml | capture |
|---|---|
| `identity` | `session.json` (`@@SERVERNAME`, `@@SERVICENAME`, `SERVERPROPERTY`) |
| `framing.*_spid`, `packet_id`, `first_packet_id` | headers of every reply in every file: spid 0, packet id 0 |
| `prelogin.order`, `unlisted`, `response` | `prelogin.json` |
| `prelogin.on_*`, `without_prelogin`, `legacy_login`, `unexpected`, `before_*` | `stages.json`, `recovery.json`, `malformed.json` |
| `encryption`, `tls` | `prelogin.json`, `tls.json` (and the TLS variants, written by `compile.py`) |
| `login.versions`, `login_ack`, `success` | `login.json` |
| `login.databases`, `database_case_insensitive`, `packet_size` | `login.json`, `session.json` |
| `login.failures`, `sspi`, `ignore_fedauth` | `login.json`, `client_impacket_windows_auth.json` |
| `login.malformed*` | `recovery.json`, `malformed.json` |
| `session.use_*`, `set_*`, `*_transaction*`, `miss` | `session.json` |
| `session.tm_*`, `transaction_ids`, `attention`, `reset_ack` | `attention.json`, `rpc.json`, `malformed.json`, `long.json` |
| `session.rpc_*`, `unknown_proc_id`, `prepared` | `rpc.json`, `malformed.json` |
| `session.batch_odd_length`, `malformed`, `unexpected`, `honour_ignore_status` | `malformed.json`, `limits.json` |
| `bulk_load` | `malformed.json` |
| `framing.any_type_continues`, `login.field_limit`, `session.reset_skip_transaction` | `protocol.json` |
| `{user_lower}`, `{requested_database_lower}` in messages and answers | `folding.json` |
| `session.set_options`, `set_language_any`, `honour_nocount` | `set_more.json` |
| `session.transaction_manager` | `tm.json` |
| `session.error_in_transaction` | `txn_errors.json` |
| `session.rpc_statement`, `rpc_unknown_type` | `rpc_statement.json` |
| `session.rpc_miss`, `rpc_parameter_types`, `proc_id_answers` | `procedure_forms.json` |
| `session.batch_transaction_names`, `rollback_consumes_savepoint` | `savepoints.json` |
| `session.set_options.switches`, `counts`, `honour_rowcount`, `prepared.handle_not_int`, `login.embedded_nul`, the `RETURNVALUE` ordinal of `rpc_statement.success_with_handle` before TDS 7.2 | `corners.json` |
| `limits.max_packet_len`, `packet_len_is_packet_size` | `limits.json` |
| `session.error_in_transaction.checks_keep`, `keep_rules`, `close`, `prepared.dropped_on_reset` | `refused_in_transaction.json` |
| `session.transaction_manager.max_name_bytes`, `name_too_long`, `long_name_closes`, `set_options.count_max`, 6401 in `rpc_statement.statement_errors` | `edges.json` |
| `rpc_keywords` of the `procedures` block (words that are no name by RPC) | `sweep_relations.json` |
| `timeouts.login_secs` | `timeouts.json`: closed after 60.0 s, whatever had been sent before the login |

## Values that are not observations

| value | why |
|---|---|
| `framing.spid_min`, `spid_max` | the identifier is PostgreSQL's process number; one was recorded (181). The range is an assumption |
| `timeouts.idle_secs`, `session_secs`, `write_secs`, `tls_handshake_secs` | bounds of the engine. The reference kept an idle logged-in connection for the 75 s that were watched |
| `limits.max_message_bytes`, `max_messages`, `max_input_bytes`, `max_rpc_*`, `max_value_bytes`, `max_headers`, `max_features`, `max_event_text`, `prelogin.max_options` | bounds of the engine |
| `session.prepared.max_statements`, `session.batch_transaction_names.max_savepoints` | bounds of the engine |
| `session.error_in_transaction.keep_on_miss` | a choice: the reference runs most statements the engine does not know |
| `tls.handshake_packet_size` | the handshake records seen fit one packet |
| `limits.max_unheard_logins`, `session.transaction_manager.max_savepoints` | bounds of the engine |
| `session.transaction_manager.rollback_without_and_begin` | not captured: built like the captured commit |
| `IDENTITY_INSERT` in `session.set_options.known` | not captured: it needs a table |

## What the recorded answers can and cannot do

- An answer is found by the text of a batch, by the statement of an RPC, or, for a procedure
  that carries no statement, by its name and the values of all its parameters. The answer of a
  statement does not depend on parameter values. A statement that was not captured is first offered to the generic
  rules below; what no rule claims gets the captured answer for a syntax error. A call of a
  procedure that runs a statement (`sp_executesql` and its relatives) is answered about the
  statement, as a batch would be.
- Result sets are typed (`col_metadata`, `row`) where the types are ones the engine encodes
  and the client asked with TDS 7.2 or later; the rest are replayed bytes
  (`min_tds_version: 0x72000000`), which a TDS 7.1 client gets as a miss. Rows of those bytes
  that name their NULL columns in a bitmap reach a client below TDS 7.3B as plain rows, as the
  reference sends them. One captured TDS 7.1 answer (`EXEC sp_helpuser`, impacket) could not
  be typed and is left out.
- An answer is given in every database only where the sweep `conditions` heard the same in
  `master`, `northwind`, `tempdb` and `msdb` (dates and, for statements about the session,
  values aside). Otherwise it is given in the database it was recorded in, and in the others
  what the sweep heard there, when the sweep's answer where it was recorded agrees with the
  recorded one. `SELECT DB_NAME()` is filled in by the engine.
- Filled in for the asking connection: `@@SPID`, `HOST_NAME()`, `APP_NAME()` (also the call
  `host_name` by RPC, written as a typed `RETURNVALUE` from its recorded layout), the login
  name, and in `sys.dm_exec_sessions` of `@@SPID` the columns `session_id`, `host_name`,
  `program_name`, `client_interface_name` and `login_name`. That the last of these columns
  follow the login like this was seen for one client (the probe's names) only.
- Dates, times, other sessions and catalog values are those of the capture. That holds for
  `getdate`, `getutcdate`, `now` and `newid` called by RPC too, and for the role `a` in
  `sys.database_principals` of `master`, which the sweep of the procedures had made
  (`sp_addrole 'a'`) before the views were recorded.
- Answers given under `SET NOCOUNT ON` are not recorded: the engine takes the counts out
  itself.

## Procedure names

The `procedures` block of `exchanges.yaml` says what the reference says of a procedure that no
recorded answer covers, by batch (`EXEC name`, or a batch starting with a name) and by RPC. It
is compiled from:

- `sweep_names.json`: every name of `capture/names.py` and of the captures run with `EXEC` in
  `master` and `northwind`: which names the server refuses as not supported, plus the function
  and type names of its own catalogs (`pg_proc`, `pg_type`) and what it has outside them;
- `sweep_words.json`: every word of its lexer, alone, with an argument, after `EXEC` and after
  `SELECT`: which words are read as something else than a name;
- `procedure_forms.json`: qualified names, databases and schemas there are not, argument and
  parameter types, names over the length the server keeps.

A name the server refuses is refused when written without a qualifier. A missing name is said
to be missing with the types of its arguments. A name the server has, a request the block
cannot read (a variable, `OUTPUT`, a second statement, four name parts) and a longer name are
a miss.

## Generic rules

`compile.py` writes them into `exchanges.yaml` after the recorded answers (marked
`source: miss`, so they are still reported as misses); the first that matches answers, and an
exchange for the statement itself always goes first. They generalise from the captures
`words` and `sweep_words` (every word of T-SQL and PostgreSQL alone, with an argument and after
`SELECT`), `procedures` and `catalog_names` (what exists) and are held to `generic.json`,
`words.json` and `corners.json` by the replay, and each rule that says something of its own is
shown, with no recorded answer beside it, to say for at least one captured statement what the
reference said.

| rule | what it answers | basis |
|---|---|---|
| `unknown-property` | `SELECT SERVERPROPERTY('x')` of a property not captured: the empty `sql_variant` | `session.json`, `serverproperty.json`, `generic.json` |
| `select-integer`, `select-negative-integer` | `SELECT n`, `SELECT -n` up to 2147483647: an `int` of that value | `generic.json` |
| `select-string` | `SELECT '...'` of up to 128 printable characters: a `varchar(max)` of that text | `generic.json` |
| `waitfor`, `reconfigure` | `WAITFOR DELAY`/`TIME '...'`, `RECONFIGURE [WITH OVERRIDE]`: not currently supported | `session.json`, `words.json`, `generic.json` |
| `unknown-isolation-level` | the syntax error that names the level | `set_more.json` |
| `postgres-word`, `reserved-word`, `select-reserved-word`, `select-word` | the words the server reads in a way of its own; `reserved-word` and `select-word` claim nothing | `sweep_words.json` |
| `unknown-column` | `SELECT word`: there is no such column (up to 63 characters) | `words.json`, `generic.json` |
| `catalog-table` | claims nothing for catalog schemas, other databases' catalogs, `sys*`, `pg_*`, the catalog relations and the lab's table | `catalog_names.json`, `views.json` |
| `table-word` | claims nothing for `SELECT * FROM word` where the word is one the server reads otherwise | `sweep_relations.json` |
| `unknown-table` | `SELECT * FROM x` (or `dbo.x`, `#x`): there is no such relation | `generic.json` |

What the generalisation assumes: that any other name of the same shape is read like the
captured ones, and that a procedure name none of the sweeps, catalogs and captures holds is
missing from the server. A name the server has that none of them holds would be said to be
missing.

## Differences from the reference that the replay lists

`tests/captured_babelfish.rs` replays every recorded conversation and compares the replies
byte for byte; each conversation that differs is named there with its reason, and the test
fails if a listed one starts to match:

| conversation | difference |
|---|---|
| `login/postgres_user` | the reference has an error of its own for the user name `postgres` |
| `login/packet_size_512`, `4095`, `8000`, `16384`, `32767`; `views/views_master`; `catalog_names` | the reference cuts a large `nvarchar(max)` value into chunks at packet boundaries; the engine sends one chunk |
| `recovery/prelogin_bad_offset_then_good` | the reference answers the next pre-login with the version option alone |
| `client_pyodbc` | the answer of a statement does not depend on parameter values |
| `refused_in_transaction` (`refused_batch_30`) | the syntax error of `EXEC ''` is not recorded; the miss keeps the transaction the reference ends |
| `edges` | a lower-case `n'...'`, `name@...`, the schemas `public` and `pg_toast`, a name with a space, unclosed comments, two aliased statements that are not recorded and a `SET ROWCOUNT` value that cannot be taken are the miss; the engine takes a reserved word after `BEGIN TRAN` as the name; `sp_who`, `sp_helpdb` and `sp_helpuser` name sessions, dates and identifiers of the moment |
| `tm/tm_odd_names`, `tm_after_odd_name` | after a savepoint name of an odd length the reference closes that connection at a later request |
| `generic/generic_northwind` | a national string literal has no rule (its column type depends on its length) |
| `generic/unclaimed` | catalog relations, other databases' catalogs and relations of three parts are not claimed missing, though the reference says so |
| `procedures/procedures_master`, `client_catalog` (`catalog#1`), `procedure_held`, and the `sp_who` calls of `procedure_forms` | `sp_helpdb` names dates and `sp_who` the running sessions of the moment (only their columns are compared) |
| `procedure_forms` | functions run as procedures, the argument counts of `xp_` procedures, `master..sp_executesql` in a batch, `EXEC public.x`, a system procedure in a database it was not recorded in, cursor procedures and everything the `procedures` block does not read are misses; the error of a recorded call asked as `sys.sp_databases` names it without the qualifier |
| `savepoints` | syntax errors that are not recorded are the miss; transaction statements inside a batch of several are not run; a statement nothing knows leaves the transaction open, where the reference's syntax error ends it |
| `corners` | statements with no rule (names over 63 characters, numbers beyond 32 bits, `SELECT * FROM 5`, `dbo.#x`, national literals, aliases) and `SET ROWCOUNT ON`, `-1` are the miss; for a null handle the reference names a number left over from before |
| `tls/tls_tls10`, `tls_tls11`, `tls_tls13` | not replayed: the client's TLS bytes are not in the record, and the protocol versions are the TLS upgrader's configuration. The reference took TLS 1.2 and answered a TLS 1.3 hello with `protocol_version`; the capture client could not offer 1.0 or 1.1, so those are unknown |

The descriptors of transaction changes are renumbered on both sides, in the order they first
appear, before comparing: the reference numbers transactions as PostgreSQL does. It counts
statements and procedures run in between as well, which the engine does not.

`tests/conditions_replay.rs` holds the answers to `conditions.json`, database by database and
version by version. It leaves out of the comparison dates, GUIDs made on the spot, object
identifiers and the estimated size of a table; compares only the columns of `SELECT @@SPID`,
`sp_who`, `sys.dm_exec_sessions` and `sys.database_principals`; skips what the reference did not
answer in time; and allows a miss at TDS 7.1. It also asks for every word of
`sweep_relations.json` the server reads otherwise, where only a miss or the reference's own
words pass.

Timing is not compared.
