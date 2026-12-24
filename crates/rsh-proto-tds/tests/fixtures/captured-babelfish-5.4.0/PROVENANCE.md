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
| Captured | 2026-12-23T22:33Z (scripted conversations), 22:40Z (client programs); 2026-12-24 (the groups `words`, `procedures`, `views`, `catalog_names`, `generic`, `rpc_statement`, `folding`, `tm`, `txn_errors`, `set_more`, `protocol`, and nmap 7.98); x86_64 host |

`captures/versions.txt` holds the versions the run itself recorded.

## Commands

```sh
lab/refs/babelfish-5.4.0/capture/run.sh OUT            # fresh stack, every group, then down
cp OUT/*.json OUT/versions.txt captures/               # in this directory
python3 -B lab/refs/babelfish-5.4.0/capture/compile.py crates/rsh-proto-tds/tests/fixtures/captured-babelfish-5.4.0
```

The groups of 2026-12-24 were run one at a time (`probe.py OUT GROUP`) against a stack
started with `lab/up.sh`, so their transaction numbers and dates are later ones; `generic` and
`rpc_statement` answers are held to the reference by the replay, not compiled.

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
| `limits.max_packet_len`, `packet_len_is_packet_size` | `limits.json` |
| `timeouts.login_secs` | `timeouts.json`: closed after 60.0 s, whatever had been sent before the login |

## Values that are not observations

| value | why |
|---|---|
| `framing.spid_min`, `spid_max` | the identifier is PostgreSQL's process number; one was recorded (181). The range is an assumption |
| `timeouts.idle_secs`, `session_secs`, `write_secs`, `tls_handshake_secs` | bounds of the engine. The reference kept an idle logged-in connection for the 75 s that were watched |
| `limits.max_message_bytes`, `max_messages`, `max_input_bytes`, `max_rpc_*`, `max_value_bytes`, `max_headers`, `max_features`, `max_event_text`, `prelogin.max_options` | bounds of the engine |
| `session.prepared.max_statements` | bound of the engine |
| `tls.handshake_packet_size` | the handshake records seen fit one packet |
| `limits.max_unheard_logins`, `session.transaction_manager.max_savepoints` | bounds of the engine |
| `session.transaction_manager.rollback_without_and_begin` | not captured: built like the captured commit |
| `IDENTITY_INSERT` in `session.set_options.known` | not captured: it needs a table |

## What the recorded answers can and cannot do

- An answer is found by the text of a batch or the statement of an RPC. It does not depend on
  the values of parameters. A statement that was not captured is first offered to the generic
  rules below; what no rule claims gets the captured answer for a syntax error. A call of a
  procedure that runs a statement (`sp_executesql` and its relatives) is answered about the
  statement, as a batch would be.
- Result sets are typed (`col_metadata`, `row`) where the types are ones the engine encodes
  and the client asked with TDS 7.2 or later; the rest are replayed bytes
  (`min_tds_version: 0x72000000`), which a TDS 7.1 client gets as a miss. One captured TDS 7.1
  answer (`EXEC sp_helpuser`, impacket) could not be typed and is left out.
- Dates, times, sessions and catalog values are those of the capture.
- Answers given under `SET NOCOUNT ON` are not recorded: the engine takes the counts out
  itself.

## Generic rules

`compile.py` writes them into `exchanges.yaml` after the recorded answers (marked
`source: miss`, so they are still reported as misses); the first that matches answers, and an
exchange for the statement itself always goes first. They generalise from the captures
`words` (every word of T-SQL and PostgreSQL alone, with an argument and after `SELECT`),
`procedures` and `catalog_names` (what exists) and are held to `generic.json`, `words.json`
and `procedures.json` by the replay, and each rule that says something of its own is shown, with no
recorded answer beside it, to say for at least one captured statement what the reference said.

| rule | what it answers | basis |
|---|---|---|
| `unknown-property` | `SELECT SERVERPROPERTY('x')` of a property not captured: the empty `sql_variant` | `session.json`, `generic.json` |
| `select-integer`, `select-negative-integer` | `SELECT n`, `SELECT -n` up to 2147483647: an `int` of that value | `generic.json` |
| `select-string` | `SELECT '...'` of up to 128 printable characters: a `varchar(max)` of that text | `generic.json` |
| `waitfor`, `reconfigure` | not currently supported | `session.json`, `words.json` |
| `unknown-isolation-level` | the syntax error that names the level | `set_more.json` |
| `postgres-word`, `reserved-word`, `select-reserved-word`, `statement-word` | the words the server reads in a way of its own; `statement-word` claims nothing | `words.json` |
| `unknown-column` | `SELECT word`: there is no such column | `words.json`, `generic.json` |
| `catalog-table` | claims nothing for catalog schemas, other databases' catalogs, `sys*`, `pg_*`, the catalog relations and the lab's table | `catalog_names.json`, `views.json` |
| `unknown-table` | `SELECT * FROM x` (or `dbo.x`, `#x`): there is no such relation | `generic.json` |
| `system-procedure` | claims nothing for the `sp_`/`xp_` procedures the server has | `catalog_names.json`, `procedures.json` |
| `master-procedure-*`, `unknown-procedure-*`, `unknown-statement-*` | there is no such procedure, naming the kind of its one argument | `words.json`, `generic.json`, `procedures.json` |

What the generalisation assumes: that any other name of the same shape is read like the
captured ones, and that a name absent from the lists is absent from the server.

## Differences from the reference that the replay lists

`tests/captured_babelfish.rs` replays every recorded conversation and compares the replies
byte for byte; each conversation that differs is named there with its reason, and the test
fails if a listed one starts to match:

| conversation | difference |
|---|---|
| `login/postgres_user` | the reference has an error of its own for the user name `postgres` |
| `login/packet_size_512`, `4095`, `8000`, `16384`, `32767`; `views/views_master`; `catalog_names` | the reference cuts a large `nvarchar(max)` value into chunks at packet boundaries; the engine sends one chunk |
| `malformed/rpc_garbage` | the reference reads past the end of the call and names the byte it finds there |
| `recovery/prelogin_bad_offset_then_good` | the reference answers the next pre-login with the version option alone |
| `client_pyodbc` | a recorded answer does not depend on parameter values |
| `tm/tm_odd_names`, `tm_after_odd_name` | after a savepoint name of an odd length the reference closes at a later request |
| `generic/generic_northwind` | a national string literal has no rule (its column type depends on its length); `EXEC sys.sp_helptext 'zz'`, which the server refuses although it has the procedure, is claimed by no rule |
| `generic/unclaimed` | names in catalog schemas, other databases' catalogs and three-part names are not claimed missing, though the reference says so |
| `procedures/procedures_master` | `sp_helpdb` names dates and `sp_who` running sessions of the moment (only their columns are compared); a large value of `sp_helpuser` is cut into chunks |
| `tls/tls_tls10`, `tls_tls11`, `tls_tls13` | not replayed: the client's TLS bytes are not in the record, and the protocol versions are the TLS upgrader's configuration. The reference took TLS 1.2 and answered a TLS 1.3 hello with `protocol_version`; the capture client could not offer 1.0 or 1.1, so those are unknown |

The descriptors of transaction changes are blanked on both sides before comparing: the
reference numbers transactions as PostgreSQL does.

Timing is not compared.
