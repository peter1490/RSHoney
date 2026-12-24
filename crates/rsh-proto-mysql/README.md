# rsh-proto-mysql

Persona-driven server engine for MySQL-family decoys (classic client/server protocol, 4.1+
handshake). It speaks the wire protocol byte for byte as a persona describes it, captures
every credential, statement, upload, file request and anomaly, and contains **no database**:
statements are answered by a `QueryResponder` (recorded exchanges by default) and everything
else is reported as a *miss* for another component (a database twin) to take over. It never
binds or listens, never opens a file or an outbound connection, never sends a LOCAL INFILE
request, and never executes anything the client sends.

## Public API

```rust
pub async fn serve_connection(
    io: impl rsh_base::Io, conn: ConnInfo, persona: Arc<MyPersona>,
    handler: Arc<dyn MyHandler>, env: Arc<dyn Env>,
) -> Result<MySummary, MyError>;              // Err only for an invalid persona

pub trait MyHandler: Send + Sync + 'static {
    fn on_event(&self, conn: &ConnInfo, event: &MyEvent);
    /// A credential event: `false` when it could not be kept, and the engine then cuts its
    /// password from nothing. Default: `on_event`, kept.
    fn on_credential(&self, conn: &ConnInfo, event: &MyEvent) -> bool;
    /// Awaited before the next message, within a bound: a caller whose queue is full slows
    /// the client here instead of dropping credentials. Default: at once.
    fn wait_for_room(&self) -> BoxFuture<'_, ()>;
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader>;
    fn auth_policy(&self) -> &dyn AuthPolicy;
    fn responder(&self) -> &dyn QueryResponder;
    fn classifier(&self) -> &Classifier;
    fn upload_sink(&self) -> &dyn UploadSink;
    fn admit(&self, conn: &ConnInfo) -> Admission { Admission::Accept }
    fn connection_id(&self, conn: &ConnInfo) -> Option<u32> { None }
    // Server-wide prepared-statement ids (persona `mariadb.server_statement_ids`);
    // `MyServices` hands them out from one counter.
    fn statement_id(&self, conn: &ConnInfo) -> Option<u32> { None }
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;
    // caching_sha2_password cache (persona `auth.fast_auth: cached`); server-wide in a real
    // server, so a per-connection handler that keeps the defaults never fast-authenticates.
    fn auth_cache_contains(&self, user: &str) -> bool { false }
    fn auth_cache_insert(&self, user: &str) {}
    fn auth_cache_flush(&self) {}         // effect `flush_auth_cache` (FLUSH PRIVILEGES)
}
pub struct MyServices;                        // ready-made handler: new(responder).with_*(),
                                              // with_sequential_ids(first), with_auth_cache(capacity)

pub trait QueryResponder: Send + Sync {
    fn respond<'a>(&'a self, req: &'a QueryRequest<'a>) -> BoxFuture<'a, Answer>;
}
pub struct RecordedResponder;                 // new(Exchanges) / from_yaml(&str) -> Result<_, DescriptorError>
pub struct FallbackResponder; pub struct MissResponder;

pub trait UploadSink { fn open(..) -> BoxFuture<Result<Box<dyn UploadWriter>, SinkError>>; }
pub struct MemoryUploadSink; pub struct NullUploadSink;
pub fn default_classifier() -> Arc<Classifier>;  // heuristics/mysql.yaml
// Classification { classes, rules, targets, paths }: `paths` holds the file path a statement
// names (`INTO OUTFILE '/p'` → `/p`, never the selected payload), from the `paths` sequences
// of the heuristics table.
pub mod codec; pub mod auth; pub mod sqltok;     // lossless codec, password helpers, tokenizer
// codec::parse_client_hello_with(p, max_attrs, Some(ssl_request_caps)): read a handshake
// response with the capability flags of the SSL request.
// Persona types at the crate root, among them Protocol, TlsResponseCaps, OutOfOrderSeq,
// Charsets (collation(id), default_of(name), maxlen_of(id)), CollationEntry, CharsetEntry,
// LinkedVariables, AccountMatch, ChangeUserAuth, MalformedScramble, DatabaseAccess, Diagnostics.
```

A statement error marked `fatal` in the persona ends the session after the error is sent
(`EndReason::FatalError`), as a server does.

`MySummary`: end reason, connection id, user, database, client (`_client_name _client_version`
or `program_name`), TLS summary, principal, compression, statement / miss / credential /
upload counts, bytes in/out, peak buffered bytes, duration.

Events (`MyEvent { seq, elapsed_ms, kind }`, serde, tagged `type`): `session_start`,
`greeting` (connection id, capabilities, scramble), `ssl_request`, `tls_upgrade`,
`client_hello` (capabilities and names, flags the server did not advertise, max packet,
charset, user, database, plugin, connection attributes in order, driver, non-zero filler,
zstd level, trailing bytes, **raw packet**), `auth_plugin` (rule, client plugin, switched),
`public_key_request`, `credential` (`rsh_base::CapturedCredential` + decision + verified +
password path `tls`/`plain`/`rsa{padding}`, and `initial`: the response sent before a plugin
switch, `InitialResponse`), `login_complete`, `command` (name + raw body),
`change_user`, `statement` (path, raw, normalised, classification, parameters, outcome),
`miss` (raw, normalised, literal-normalised, parameters, full session state), `file_request`
(LOCAL INFILE path, recorded and refused), `prepared`, `variable_changed`,
`database_changed`, `upload_start`/`upload` (origin, SHA-256, size, stored, truncated),
`anomaly`, `timeout`, `unanswered`, `session_end`.

A statement's outcome is `not_run` when it was received and not run: an earlier statement of
the same query (or row of the same bulk execution) failed, or the client was gone.

### A client that leaves

A client may send its login and every command at once and close, or reset. A reply that cannot
be written does not end the session: `unanswered` is emitted before the first record of what
follows, and what had been sent is read and recorded, within `limits.close_grace_ms` (default
2000) and `limits.close_grace_bytes` (default 256 KiB). Nothing is written, asked of the
responder or applied:

- statements are `not_run`, commands get their `command` event, passwords in statements and
  replication registration are reported as credentials, and uploads are kept;
- `COM_CHANGE_USER` records its authentication data as a credential and logs nobody in;
- an unfinished query is recorded with an `anomaly` (`malformed`, insufficient data);
- an authentication round that would need an answer from the client ends the exchange.

When the server ends the session itself, what it had already received behind the login is
recorded the same way, without reading more.

`template` and `matcher` are the same files as in `rsh-proto-postgres`; `sqltok`, `upload`
and `classify` began as the same files and have diverged.

### What one request may cost

A statement costs at most `max_work` units of the descriptor (default 32 000 000, about a
unit per byte read or copied): the rows a table renders and their bytes, the values tested by
a condition, `LIKE` matching, the values of a result (literals and variables included) and of
an expression evaluated for each row. A statement that would cost more is a miss. A miss event
carries the session state without table rows and file contents, and at most 64 KiB of user
variables and of prepared statement texts.

## Persona (`MyPersona`, YAML/JSON, `deny_unknown_fields`, `validate()`)

| Section | What it controls |
|---|---|
| `facts` | Free values for templates (`{fact.x}`). Exchanges also see `{fact.auth_public_key}`, the PEM of `auth.key_pair`, unless a fact of that name is set |
| `greeting` | **Byte layout** of the initial handshake as a list of items (`u8`/`u16`/`u32`/`hex`/`zeros`/`cstr`/`str` templated, `scramble: [from, to]`, computed fields `conn_id`, `caps_low`, `caps_high`, `caps_ext`, `charset`, `status`, `scramble_len_plus_one`, `default_plugin`); capability names; `advertised_only` (advertised, never negotiated); extended capabilities; charset; status; scramble length and byte range with exclusions; connection-id range; admission check before the greeting or after the response; whether pre-handshake errors carry `#SQLSTATE` |
| `tls` | Non-TLS bytes pipelined after the SSL request: `reject` (optional clear-text error) / `discard` / `carry`. TLS is offered only when the handler has an upgrader |
| `auth` | Plugin named in the greeting; rules (first match on connection type, users and `account: any/known/unknown` → `mysql_native_password`, `caching_sha2_password`, `sha256_password`, `mysql_clear_password`, `client_ed25519` (alias `ed25519`; never the greeting's plugin), `parsec` (needs `auth.parsec`: `iteration_factor` ≤ 6, `salt_seed_hex`), `reject`, with an error key and an optional per-rule switch scramble); switch scramble `same`/`new`; caching_sha2 fast path `never`/`when_verified`/`cached` (the handler's cache); error for a client without `PLUGIN_AUTH`; a caching_sha2 token of the wrong length: full authentication or failure; `COM_CHANGE_USER` always switches with a new scramble or only when needed; the decoy's RSA key pair (public PEM sent verbatim); `factors` (multi-factor authentication, at most two, asked at login and on `COM_CHANGE_USER`: `users`, `plugin`, `data_hex` sent in the `AuthNextFactor` packet, `answer` `password` (checked by the policy) / `token` (accepted) / `refuse`, `error`) |
| `compression` | zlib on/off, zstd on/off (zlib wins when a client asks for both), minimum length to compress, zlib level |
| `session` | Databases and per-user `database_access`; variables (templated value, read-only, tracked, stored value per written value, `invalid_error` for a literal outside `values`, `global_error` for `SET GLOBAL` of a session-only variable, per-variable error for SET and for `= DEFAULT` with exempt users, warnings per SET, `session_only`: no `GLOBAL` value, and `check`: the kind of value `SET` takes — `integer` with limits and unit, `number`, `enumeration`, `set` of members by bit as `sql_mode`, `engine`, `time_zone`, `character_set`, `collation` — judged for every value written, also a computed one); autocommit; `implicit_transaction_words`; `implicit_commit` (the leading words of the statements that commit the open transaction and end its savepoints, the exceptions, and the error codes that are refused before committing); `read_only` (the variable of the access mode, the refusal and the one for changing it inside a transaction, which statements a read-only transaction refuses, and which others use up a `SET TRANSACTION` given to the next one); session-tracking switches (schema, state change, system variables, schema in the login OK, transaction state); `COM_SET_OPTION` reply (EOF, OK or end packet); `COM_STATISTICS` text (`{uptime}`); `comment_only_ok` (a query of comments alone is OK, preparing
one is `unsupported_prepared`) and `comment_version` (`/*!NNNNN … */` above it is a comment); parameter column definition sent after a prepare; behaviour of a prepare that misses (`error` / `accept`); `diagnostics.carry` (warning count of non-statement commands); `cursors` (server-side cursors: `max_open`, `max_bytes`, beyond which the rows are sent at once; `clear_column_flags`, `original_name_from_alias`: how columns change once materialised); `optional_metadata` (`variable`, the `none` values that leave column definitions out, `eof_without_metadata`, `unsupported_error` for a client without the capability) |
| `limits` | Payload size and oversized action, attributes kept, statements per query, tokens, prepared statements, parameters, upload cap, total input, event text size, auth rounds, `close_grace_ms` and `close_grace_bytes` (what is still read from a client that left) |
| `timeouts` | Connect, wait, interactive (each with optional error and an optional session variable that overrides it), session |
| `protocol` | Sequence number of the out-of-order error; refusal of pre-4.1 responses; command byte → error key; error for an empty packet and for a command byte without a body; `COM_INIT_DB` name cut at NUL; capability flags used for the response after TLS (`response` / `ssl_request`); `replication` (`register`, `dump`: `unknown` / `ok` / `eof` / `{error: key}`, for replication commands not in `command_errors`) |
| `charsets` | Collation table (id, character set, name) and character sets (default collation, bytes per character); character sets a client may not name (error key, `{value}`, sent instead of authentication); variables a client collation (handshake byte, `COM_CHANGE_USER`) sets to its character set and to its collation; the results variable whose character set converts string-column metadata (number → results collation, length → characters × bytes per character); linked variables (`character_set_connection` → `collation_connection`). Empty: no change (the earlier behaviour) |
| `pacing` | Delay before the login OK, after a failure, per query (range) |
| `clock` | UTC offset for `{now:…}` |
| `mariadb` | MariaDB extensions, each acted upon only when its extended capability is advertised in `greeting.extended_capabilities`, the greeting clears `long_password`, the client asks for it and the section is set (otherwise the bit stays advertised only, the earlier behaviour): `bulk` (`COM_STMT_BULK_EXECUTE` for `stmt_bulk_operations`: `max_rows`, `error`, `result_set_error`, `insert_id` `first`/`last` for the combined OK, `info` (text of the combined OK by statement and row count), `not_negotiated_error`, `unit_results` columns with `value` `affected_rows`/`insert_id` for `SEND_UNIT_RESULTS`); `extended_metadata` (column definitions carry the responder's `extended_type`/`extended_format`); `cache_metadata` (`metadata follows` byte; `skip_unchanged` leaves out the columns of an execution equal to those the client last received for the statement; `eof_without_metadata`); `last_statement_id` (statement id `0xFFFFFFFF` names the last statement prepared); `server_statement_ids` (ids from one counter for the whole server) |
| `errors` | Every error: code, SQLSTATE, templated message, or `raw_hex` (an ERR packet only), `fatal`. Required keys are `REQUIRED_ERRORS`; optional keys used when present: `unsupported_prepared`, `malformed_packet`, `packets_out_of_order`, `public_key_unavailable`, `shutdown`, `cursor_without_result`, timeout keys. Placeholders: `user`, `host`, `database`, `using_password`, `name`, `command`, `statement`, `count`, `expected`, `max`, `plugin`, `value`, `query`, `now`, `now_unix`, `conn_id`, `uptime` |

Validation refuses `zstd_compression_algorithm` without `compression.zstd`,
`optional_resultset_metadata` without `session.optional_metadata`,
`multi_factor_authentication` without `auth.factors` (unless listed in `advertised_only`),
`compress` without zlib, a missing `protocol_41`, unknown error keys and placeholders, an unparsable key pair,
and inconsistent ranges and limits. Every field added for the captured persona has a default
that keeps the earlier behaviour.

## Descriptor (`rsh-mysql-exchanges/1`)

`exchanges[]`: `id`, `match` (`exact` raw text | `normalized` | `normalized_literals` |
`prefix` (normalised) | `pattern` (regex on normalised, captures `{match.N}`)), `when`
(`database`, `user`, `in_transaction`, `variables`, `params` — decided at execute time; a
prepare sees the description), `results[]`: `columns` (catalog, schema, table, org_table,
templated name, org_name, charset, length, type name, flags, decimals, MariaDB
`extended_type`/`extended_format`) with `rows` (text,
`null`, `{hex}`, `{template}`), or `ok` (affected rows, last insert id, templated info), or
`error` (persona key with variables, or inline code/state/message); `warnings`, `status_add`,
`effects` (`use`, `set`, `begin`, `commit`, `rollback`, `flush_auth_cache`; the engine also
emits `user_variable_kind` after a `SET @x`); or `miss: true`
without results: the statement is handed over (a miss, for a twin) even when a broader rule
below would answer it. `escalate: true` marks an answer that only a server with state gets
right: `RecordedResponder::escalates(source)` tells the caller to move the actor to a twin.
`when` also takes `after_error`, `database_created` and `table_created`. `effects` also takes
`create_database`, `drop_database`, `create_table`, `drop_table` (the names are read from the
statement and kept for the session, within `MAX_SESSION_DATABASES` 32 and `MAX_SESSION_TABLES`
64) and `delay` (milliseconds, at most 30 s). An OK may count the rows of `VALUES`
(`count_values`, `info_many`). `max_rows` (default 10 000), `max_work` (above).
`session` (optional): transaction verbs, `set` and `use_database` handled by the engine
(default on), `select_variables` (`SELECT @@x [AS alias], … [LIMIT n]`, with `typed` column
groups and value maps per variable, and `deprecated` variables that add a warning) and
`show_variables` (`SHOW [SESSION] VARIABLES [LIKE 'p']`, `status_add`) and
`select_user_variables` (`SELECT @x [AS alias], …` from the session: `string` column, and
optional `integer`, `unsigned`, `decimal`, `real`, `null`, `binary`, `unset` columns chosen by
the literal that set the variable) column definitions, and `characteristics` (`SET
[GLOBAL|SESSION|LOCAL|PERSIST] TRANSACTION` and the modifiers of `START TRANSACTION`, a closed
grammar: the isolation and read-only variables it sets and the `isolation_levels`; other
words are the persona's syntax error). Substitutions: `conn.id`, `conn.peer_ip`,
`conn.peer_port`, `session.user`, `session.database`, `var.*`, `uservar.*`, `fact.*`,
`now:<format>`, `now_unix`, `uptime` (since the fact `boot_unix`), `statement`, `word.N` (the
N-th token), `tail.N` (the statement as written from the N-th token, at most 80 bytes, as a
syntax error quotes it), `error.code`/`error.message` (the session's last error), `match.N`,
`param.N`, `rows`. Precedence: exact → normalised → literals → prefix → pattern; a
multi-statement query is first offered whole (exact rules only), then statement by statement.
Recorded tables, `shows` and `expressions` are tried after the non-pattern exchanges and before
the first pattern. Binary rows (prepared statements) are derived from the text cells and the
column type; a cell that does not fit its type is an anomaly and a miss.

`tables[]` (rows a server of the captured version holds): `id` (reported as `table:<id>`),
`schema`, `name`, `names` (`defined`: the columns are read under the names of the definition),
`columns`, `rows`, `rows_from: session_variables`, `when` (one variant per user or database),
`status_add`, `warnings`, `partial` (only these values of a column are recorded: another is a
miss), `indexed`/`covering`/`index_order` (the status flag `no_index_used` and the row order of
an indexed read), `escalate`. A `SELECT` over one table is evaluated: a column list or `*`,
`COUNT`, `GROUP_CONCAT`, `CONCAT`, `WHERE` of comparisons, `LIKE`, `IN` and `IS NULL` joined by
`AND`/`OR`, `ORDER BY`, `LIMIT`. Joins, `UNION`, subqueries, `GROUP BY` and other functions are
not: the statement is left to the other rules. `shows[]`: a regular expression over the statement
with named groups `db`, `table`, `like`, the table it lists, `LIKE` behaviour and the errors for
an unknown database or table (`listed_in`: a table that exists and has no recorded rows is
left unanswered instead; `ignore_case_databases`). `expressions`: column definitions of literals, `arithmetic`
(integer `+` `-` `*`; absent: not computed), `COUNT`, `CONCAT`
and `GROUP_CONCAT`, and the functions a select list may name (`VERSION()`, `USER()`, `NOW()`,
`SLEEP(n)`, …) with their values. A `SLEEP` holds the connection for at most
`expressions.max_delay_ms` (default 10 000; the captured descriptor: 30 000, not captured: the
reference sleeps as long as asked).

`catalog` (writes and administration, worked out per connection): `databases`,
`ignore_case_databases`, `system_databases`, `writable_system_databases` (those where tables may
be made), `reserved_words`, `accounts` (what each login user may change),
`foreign_keys`, `foreign_key_variable`, `column_types`, `errors` (by key; a missing key is a
load error), `limits` (lengths of names, comments, accounts; key and row sizes; type widths,
precision and fraction digits; the range of `TIMESTAMP`), `info` (the OK info strings), `show_databases`, `show_tables`,
`show_create_table`, `diagnostics`, `grants`, `files`, `maintenance`. Statements: `CREATE` and
`DROP DATABASE`; `CREATE [LIKE]`, `DROP`, `TRUNCATE`, `ALTER` (add and drop a column,
`AUTO_INCREMENT`) and `RENAME TABLE`; `INSERT`/`REPLACE [IGNORE]` (`VALUES`, `SET`, `SELECT`,
`ON DUPLICATE KEY UPDATE`); `UPDATE` and `DELETE` of one table; `CREATE`, `DROP`, `ALTER` and
`RENAME USER`, `SET PASSWORD`, `GRANT`, `REVOKE`, `SHOW GRANTS`; `SELECT … INTO
OUTFILE`/`DUMPFILE` and `LOAD_FILE`; `SAVEPOINT`, `ROLLBACK TO` (the session's tables as they
were) and `RELEASE SAVEPOINT`; `OPTIMIZE`, `CHECK`, `ANALYZE`, `REPAIR`; and the
listings (`SHOW DATABASES`/`TABLES`/`COLUMNS`/`CREATE TABLE`/`WARNINGS`, `DESCRIBE`) of what
the connection changed. Of a definition the
engine checks type lengths and precision, defaults, comment lengths, engine, character set and
collation, keys and their types, `AUTO_INCREMENT`, reserved words and names; of an account,
the level a privilege may be granted at and the length of its names. The checks are those of
the forms in the recorded scenarios: the server has more rules than are listed here, and a
form none of them covers may be accepted where the server refuses it. A `CREATE TABLE` with an
`ENUM`, `TIME`, `YEAR`, `JSON` or `BIT` column is a miss once the definition has passed those
checks (the engine does not convert values of these types). A statement's effect is kept in
`SessionState::catalog` (64 tables, 512 rows, 64 columns, 128 KiB a value, 512 KiB, 32
accounts and grants, 16 files, 16 savepoints), which later statements of the connection read. Nothing is
executed or written on the host, and other connections do not see it. A statement outside this
grammar is left to the exchanges and then to the miss answer. The sources of writes are
`write:…`, which `escalates` reports. `SET GLOBAL` values are kept the same way and read back by
`@@global.x`, `SHOW GLOBAL VARIABLES` and `performance_schema.global_variables`.
Values that differ over TLS use `{conn.tls_version}`, `{conn.tls_cipher}` (the suite under its
OpenSSL name) and `{tls:over TLS|in clear text}`.

## Credentials

| Plugin | Captured as | Verified |
|---|---|---|
| `mysql_native_password` | `ChallengeResponse{scheme:"mysql_native_password"}`, challenge = scramble, response = 20-byte token, `crackable` = `$mysqlna$<scramble hex>*<response hex>` (hashcat mode 11200) | against `AuthPolicy::known_password` |
| `caching_sha2_password` fast path | `ChallengeResponse{scheme:"caching_sha2_password"}`, `crackable: None` (no standard cracking format) | against `known_password`; fast success only with `fast_auth: when_verified` |
| `caching_sha2_password` full / `sha256_password` | `Plaintext` (or `PlaintextBytes`): over TLS, RSA-encrypted with the persona key (OAEP or PKCS#1 v1.5, only a plaintext that ends in NUL after the scramble XOR is accepted), or clear text on a plain connection (captured, never accepted) | policy decides; a honey account must match |
| `mysql_clear_password` | `Plaintext` | policy decides |
| `parsec` (MariaDB) | `ChallengeResponse{scheme:"parsec"}`, challenge = server nonce then client nonce, response = the 64-byte signature, `crackable: None` | the key derived from `known_password` and the account's salt (PBKDF2-HMAC-SHA512 → Ed25519); never accepted otherwise |
| a further factor | mechanism `mysql_factor:<plugin>`: `Plaintext` (`answer: password`) or the bytes as sent | `password`: the policy; `token`/`refuse`: as configured |
| `COM_REGISTER_SLAVE` password | `Plaintext`, mechanism `mysql_register_replica`, user = the report user | recorded only |
| `client_ed25519` (MariaDB) | `ChallengeResponse{scheme:"client_ed25519"}`, challenge = the 32-byte nonce of the switch, response = the 64-byte signature, `crackable: None`; another length is `PlaintextBytes`, refused | Ed25519 verification with the key derived from SHA-512 of `known_password`; never accepted otherwise |
| any, switched away | one login is one `credential` event: what the client sent for its own plugin is carried on it (`initial`: credential, verification, password path) and judged by the method switched to. A client that leaves before it answers the switch: that response is the event (decision `reject`) | — |

An empty response is the empty password. A client is never offered a weaker plugin than the
matching rule names; a client without `PLUGIN_AUTH` cannot be switched and is refused.

### Passwords written in statements

`secrets::find` finds the passwords a statement sets (`IDENTIFIED …`, `…password = '…'`, and
connection strings and URLs inside strings). The engine reports each one as a credential and,
when `on_credential` kept it, cuts it from its events. Literals are decoded as the manuals describe: `E'…'` escapes, `U&'…'`
with `UESCAPE`, character set introducers (`_utf8mb4'…'`) and hexadecimal. An unquoted value
ends at a space in a libpq connection string, at `;` in an ODBC one and at `&` in a URL query.
These rules were not compared with a server.

A caller that takes other text from a statement (a target, a file name, an object name) cuts it
with `Found::cut_value`. A string continued over lines or comments, as the server joins it, is one password.
A part of a concatenation (`'a' || 'b'`, `CONCAT(…)`) is not read as one: nothing is reported
and nothing cut. A password written another way is not found.

## What is verified against real software, and what is not

### Captured persona: MySQL 8.4.13 LTS (`tests/fixtures/captured-mysql-8.4.13/`)

Persona, recorded exchanges, scenarios and the reference's normalised answers, all read from
the Golden Lab reference `mysql-8.4.13` (official image
`mysql:8.4.13@sha256:32e5836c…`, captured 2026-12-16). `PROVENANCE.md` there gives the
commands and, field by field, the capture each value comes from; the values that are assumed
are listed there and marked in the YAML.

**Offline regression** (`tests/captured_mysql_8_4.rs`, plain `cargo test`, no Docker, no lab):
119 scenarios of real client actions (`scenarios.yaml`: logins over TLS and RSA, wrong
passwords, unknown users, every plugin, repeated failures, client-status, recon and connector
statements, scanner and attacker statements as root and as an ordinary account, every
command byte 0x00–0x21, prepared statements, `COM_CHANGE_USER`, out-of-sequence, empty and
oversized packets, idle timeout, the 648 variables read and set, client collations and
`SET NAMES`) are replayed against the engine and compared **byte for byte** with what the
reference sent (`expected.yaml`, 653 KB), after masking only what varies on the reference
itself: scramble, connection id, RSA key, `COM_STATISTICS` counters, `server_uuid`,
`pseudo_thread_id`, `statement_id`, `timestamp` (and wall-clock dates where a scenario says so).
Result: **119 identical** (62 scenarios captured 2026-12-16,
14 added 2026-12-21: server-side cursors, optional result-set metadata, `SELECT @x` of every
kind, invalid boolean values; 10 added 2026-12-23: reconnaissance, table reads, expressions,
administration statements; 2 added 2026-12-24: what clients send by themselves (`select $$`),
comment-only and empty queries, `SHOW WARNINGS LIMIT`, integer arithmetic, refusals of an
account limited to one database; 4 more that day: literals beside table columns, `ORDER BY` a
selected name, a lower-case placeholder, Connector/J's metadata statements; 10 more that day:
refused destructive statements and writes on what does not exist, a table made, filled, listed
and dropped in one session, `SET GLOBAL` read back, a file written and read back, accounts
granted and revoked, stacked statements without `CLIENT_MULTI_STATEMENTS`, OK info strings
without session tracking, the TLS status variables, constant conditions, listings with no
database selected; one more: grants and revokes on accounts the server already had; 9 more that
day: refused definitions, a UDF-drop session in the `mysql` database, savepoints,
`information_schema.COLUMNS` searched across schemas, privilege levels and account names,
refused and cut `SET` values, `sql_mode` and `SET NAMES`, row order, transaction state
tracking; 6 more that day: variables and signed numbers written against the operator, the
implicit commit, read-only transactions, definitions as shown, refused values; 1 more:
`SHOW DATABASES` without result conversion); the scramble class (20 bytes in 1..=127, never
`$`) and consecutive connection ids are asserted too. `reset-cache` runs first to empty the reference's authentication cache and
is not compared (its answer depends on earlier connections).

Reproduce against the reference (`lab/up.sh mysql-8.4.13`):
`RSH_MYSQL_LAB_TARGET=127.0.0.1:18150 cargo test --test captured_mysql_8_4 -- --nocapture`
(the same comparison, live, run on the first 62 scenarios on 2026-12-16: 61 identical + the
known difference); re-record
with `examples/lab_scenarios --expected` (PROVENANCE.md has every command).

**Differential gate** (`rsh-lab`, corpus `lab/corpus/mysql`, 50 probes; the engine served by
`examples/lab_candidate` (release build) behind a socat gateway container, so both sides are
reached from the lab the same way; 2026-12-16):

| Analysis of the reference | Byte-identical | Different, with cause | Score |
|---|---|---|---|
| first bring-up (5 reps) | **48/50** | `auth-root-pubkey`: the RSA public key is the installation's (the reference generates its own at first start); `auth-native-plugin`: one run of 250 got no byte and no close in 20 s after a 0.3 ms connect — the gateway path stalled (the engine greets at once and closes at 10 s; seen once before on another probe) | 89.6, FAIL |
| both bring-ups pooled | 1/50 | the same two, and 47 probes on the connection id only: the analysis classes the server's connection counter as a random byte, and the two bring-ups give it more entropy than one run of the engine | 33.7, FAIL |

Tools: `nmap -sV` (`rsh-lab tools --tool nmap-sv`) gives the same verdict, `MySQL 8.4.13`,
1/1. Timing fails (8 of 40 route classes pass the KS test): the engine runs on the host, one
virtual-machine crossing further than the reference container, and the nmap probes time the
connection path (about 2 ms against 0.8 ms); this is the deployment, not the engine, and is
not closed here. The engine must be restarted before a capture (`with_sequential_ids` starts
at 9, like a fresh server): a counter past 255 changes the second byte of the connection id,
which the analysis treats as fixed.

```sh
lab/out/bin/rsh-lab analyze <first-bring-up capture> --out analysis-1.json
lab/out/bin/rsh-lab capture --corpus lab/corpus/mysql --target <candidate target.yaml> --reps 5 --label candidate
lab/out/bin/rsh-lab diff --analysis analysis-1.json --candidate-captures <candidate capture> \
    --corpus lab/corpus/mysql --json diff.json --report diff.md
lab/out/bin/rsh-lab tools --tool nmap-sv --reference lab/refs/mysql-8.4.13/a/target.yaml \
    --candidate <candidate target.yaml> --service mysql --scheme mysql --out tools.json
lab/out/bin/rsh-lab score --diff diff.json --tools tools.json --out score.json --report score.md
```

**Real clients** (`real_client.py`, Oracle's `mysql` and `mysqladmin` 8.4.13 from the
reference's own image, one container at a time, same 19 actions against both, stdout, stderr
and exit status compared after masking the connection id, port, uptime and counters):
**21/21 identical** on 2026-12-24, run again with the `catalog` in place (the last two actions
run the client with zlib and zstd
compression; `status` reports the algorithm, the same on both sides) — root and erp_app over TLS (full auth, `FLUSH PRIVILEGES`),
plain with and without `--get-server-public-key`, the cached fast path, `status` (`\s`, with
the client's latin1 handshake), the recon one-liner (`@@version`, `SHOW DATABASES`,
`DATABASE(), USER(), CURRENT_USER()`, `SHOW GRANTS`), wrong password, unknown user, empty root
password, unknown and forbidden database, the attacker statements as erp_app and as root,
`LOAD DATA LOCAL INFILE` with `--local-infile=1`, `--default-auth` native and sha256,
`mysqladmin version status ping`, `SELECT COUNT(*) FROM customers`.
Reproduce: `python3 tests/fixtures/captured-mysql-8.4.13/real_client.py <ref host:port>
<engine host:port> <out.json>` with the engine served by `examples/lab_candidate`.
`nmap -sV` gives the same verdict (`MySQL 8.4.13`) for both; `nmap -sV -sC` output is identical
but for the TLS certificate (the deployment's) and the order of the capability list, which
varies from run to run on the reference too.

Every `mysql` 8.4 client sends `select $$` on connecting (to learn whether `$$` quotes a
routine body); the reference's general log does not show it (a statement that does not parse is
not logged), a packet capture does. It is answered with the reference's syntax error.

**Tools on the recorded answers** (2026-12-24, the reference and `examples/lab_candidate` run
side by side; `mysqldump`, `sqlmap`, `hydra -t 1`, the nmap scripts and the connectors below
were run again after the latest `catalog` changes, the four-task `hydra` count, `--os-shell`,
`mariadb`, `mariadb-dump` and PyMySQL were not): `mysqldump --all-databases`, `mysqldump northwind_erp` as root
and as erp_app (Oracle 8.4.13): no errors but the one the reference gives erp_app; the dumps
of `northwind_erp` are identical, the full dump differs in installation timestamps, password
hashes and the rows of `help_topic`, `time_zone_transition` and `time_zone_transition_type`
(not recorded, given empty). `sqlmap -d` 1.8.4 (banner, user, databases, tables, columns,
count, dump, users, password hashes, privileges, file read, `--search`, `--schema`,
`--sql-query`, `--os-cmd`) differs only in the hashes and, at times, in the order of
columns (below);
`hydra mysql` finds the same two passwords (with four tasks it gives up early in about half
the runs, against the reference exactly as often as against the engine: 16 of 30 each); the
nmap `mysql-*` scripts differ in thread id, the order of found accounts and which scripts fail,
which also varies between two runs on the reference. `lab_candidate --log-misses` lists what a
tool sends that no recording covers. After these runs, the `mysql` sessions, `sqlmap --search`,
`--schema`, `--os-shell`, `mariadb`, `mariadb-dump northwind_erp` (identical to the reference's)
and PyMySQL, what was left: `SELECT * FROM performance_schema.threads` as root, and
`mariadb-dump --all-databases`, which stops at the first view of `sys` (not recorded).

**Connectors** (same day, a small program of each run against both sides and its output
compared): MySQL Connector/J 26.10.0 (connect, queries, `DatabaseMetaData` catalogs, tables,
columns and primary keys, client and server prepared statements; read-only, isolation level,
savepoint, batch and commit calls over a table the program creates) prints the same lines.
mysql-connector-python 26.10.0 (pure, with the same transaction calls) differs in two:
`version_compile_machine` (the persona's `aarch64`) and a prepared `SELECT … WHERE id = ?` on
a recorded table, which is a miss. A `SET GLOBAL` that a tool makes (`sqlmap --os-cmd` lowers
`max_allowed_packet`) reaches the next connections of the reference and not of the engine.

**Statements, by how they are answered** (captured persona):

| How | Statements |
|---|---|
| Exactly (bytes of the named scenario) | `SELECT @x` (every kind of literal, `cursor-*`, `uservar-*`), `SELECT @@x [, @@y …] [AS a] [LIMIT n]` for all 648 variables (column type per variable, `variables-select-sweep`); `SHOW [SESSION] VARIABLES [LIKE]` (`show-variables-erp`); `SET [SESSION] x = …` and `= DEFAULT` for every variable, with the per-variable error, warning and tracking (`variables-set-sweep`); `SET NAMES … COLLATE …`, `SET autocommit`, `SET character_set_results = NULL`, `USE` (`session-state-erp`); `SELECT VERSION()`, `DATABASE()`, `USER()`, `CURRENT_USER()`, `select DATABASE(), USER() limit 1` (the client's `status`), `SELECT DATABASE(), USER(), CURRENT_USER()` (`recon-combined-*`), `SELECT 1`, `SELECT 2`, `SELECT @@version_comment, 1`, `SHOW WARNINGS`, `SHOW DATABASES`, `SHOW GRANTS` (root, erp_app), `SELECT user, host FROM mysql.user` and `FLUSH PRIVILEGES` (root), `SELECT LOAD_FILE('/etc/passwd')`, `SET GLOBAL general_log = 'ON'/'OFF'` (root), `BEGIN`/`COMMIT`/`ROLLBACK`, `COM_FIELD_LIST customers`, prepared `SELECT ?` and `SELECT @@version`, every `COM_*` byte; the client collation of the handshake and of `COM_CHANGE_USER` (all 256 handshake bytes swept; ucs2/utf16/utf16le/utf32 refused with 1231) and `SET NAMES`/`SET character_set_*`, with result metadata in the session's character set (`charset-*`) |
| From recorded rows (`tables`, `shows`, `expressions`; `gen_statements.py`) | `SHOW` `DATABASES`, `[FULL] TABLES`, `[FULL] COLUMNS`/`DESCRIBE`, `CREATE TABLE`, `CREATE DATABASE [IF NOT EXISTS]`, `INDEX`, `TABLE STATUS`, `[GLOBAL|SESSION] STATUS`, `GLOBAL VARIABLES`, `ENGINES`, `PLUGINS`, `PRIVILEGES`, `CHARACTER SET`, `COLLATION`, `OPEN TABLES`, `TRIGGERS`, `EVENTS`, `PROCEDURE/FUNCTION STATUS`, `REPLICA STATUS`, `REPLICAS`, `BINARY LOG STATUS`, `BINARY LOGS`, `[FULL] PROCESSLIST`, `PROFILE(S)`; `SELECT` over `information_schema` (schemata, tables, columns of `northwind_erp` and `mysql`, privileges, plugins, engines, processlist, routines, triggers, events, views), the `mysql` system tables, `northwind_erp.customers`/`orders`, `performance_schema` (variables, status, processlist, accounts, hosts, users) and `sys.version`; select lists of literals and known functions |
| Computed (`expressions`) | literals (also beside the columns of a recorded table), `+` `-` `*` over integers, `COUNT`, `CONCAT`, `GROUP_CONCAT`, `ORDER BY` a selected name or position, the recorded functions |
| By pattern (a captured answer for one statement, given to others of its shape) | `… INTO OUTFILE/DUMPFILE` (root 1290 `--secure-file-priv`; erp_app 1227 FILE), `LOAD_FILE` of other paths (NULL), `LOAD DATA INFILE` (root 1290; erp_app 1045), `LOAD DATA LOCAL INFILE` (3948, never a file request), `CREATE FUNCTION … SONAME` (root 1126 with `@@plugin_dir`, 1124 for a name with a path; erp_app 1044), `INSTALL PLUGIN` (root 1126, 1124 for a path; erp_app 1142), `SET GLOBAL general_log_file` (root 1231), `SET GLOBAL` by erp_app (1227), `SELECT … FROM mysql.x` by erp_app (1142), `SELECT … FROM <unknown table>` (1146), `COM_FIELD_LIST` of tables that do not exist (1146), a variable set to a value other than `DEFAULT` (the error found for `DEFAULT`) |
| Worked out per connection (`catalog`; `escalates`, the farm moves the actor to a twin) | the grammar of the `catalog` section above, `SET GLOBAL`/`PERSIST` of the recorded variables, replication statements (recorded answers); later statements of the connection see the effect, other connections do not |
| Not covered (a miss: a twin answers; without one the persona's 1064 syntax error, which a real server would not send for a valid statement) | joins, `UNION`, subqueries, `GROUP BY` and aggregates other than `COUNT`/`GROUP_CONCAT`, `SHOW … WHERE` other than routine status by database, `EXPLAIN`, `SHOW ENGINE … STATUS`, `SHOW CREATE VIEW/PROCEDURE/FUNCTION/USER` of others, `HELP`, a function of a column in a select list (`SELECT length(x) FROM t`), most functions without a table too (`SELECT hex('a')`, `unhex`, `length`, `upper`, `md5`, `if`, `substring`, `ascii`, `char`, `concat`; several of them are worked out in the value of a `SET` or an `INSERT`), `SELECT … FOR UPDATE`/`FOR SHARE`/`LOCK IN SHARE MODE` of a table the connection made, `DO`, `CREATE INDEX`, `COMMIT`/`ROLLBACK AND CHAIN`, `START TRANSACTION WITH CONSISTENT SNAPSHOT` under another isolation level than `REPEATABLE READ`, a statement that costs more than `max_work`, user variables assigned in `SELECT`, `SELECT … INTO @v`, stored programs, statements on databases and tables not recorded, `SHOW COLUMNS`/`CREATE TABLE`/`INDEX` of a system table that exists but is not recorded, a prepared statement with placeholders over recorded rows |

**Known and assumed differences** (captured persona):
- State is per connection: an account, a grant, a table, a file or a global value made on one
  connection is not there on the next (a real server keeps it; `escalates` is the handover).
- `SHOW WARNINGS` after a recorded result that counts a warning whose text was not recorded
  (`SHOW PROCESSLIST`: 1287) is a miss.
- While `character_set_results` is `NULL` (Connector/J sets it), recorded answers other than
  `SHOW DATABASES` mostly keep the column character sets recorded under `utf8mb4`; a real server
  then describes each column in its own.
- Not handled (a miss): `CREATE TEMPORARY TABLE`; `SHOW CREATE TABLE` of a session table with
  a key over several columns or a non-unique one, or with column options the engine does not
  keep; `SHOW INDEXES` of a table the connection made; `SHOW TABLE STATUS` of a database it
  changed; `information_schema.STATISTICS`; `LOAD DATA` of a file the session wrote; `UPDATE`
  of several tables; `REVOKE IF EXISTS`; column privileges (`GRANT SELECT(c)`); a comparison of
  a date column with a number; a number literal outside `BIGINT` or with an exponent in a
  select list; `SHOW FULL COLUMNS` of a table the connection made.
- A definition is a miss when it has `SET(…)`, `FLOAT(m,d)`, a time type with a fraction,
  `YEAR(4)`, `ON UPDATE CURRENT_TIMESTAMP`, a key on a prefix of a column, `FOREIGN KEY`,
  `CHECK`, `DEFAULT (expression)`, unique keys not written in the order of their columns, or
  an `ENUM`, `TIME`, `YEAR`, `JSON` or `BIT` column. `SHOW CREATE TABLE` of a table with a
  comment or another engine than the default is a miss.
- `LOCK TABLES` is answered but not tracked: a table that was not locked is read (the
  reference: 1100), and `DROP DATABASE` under a lock succeeds (1192).
- A read-only session refuses the writes to tables and definitions; `ANALYZE TABLE` still
  answers `OK` where the reference reports the refusal in its rows. `SET GLOBAL` of an unknown
  variable by erp_app answers 1227 where the reference answers 1193.
- A variable set from a system variable is described with the length of a long text, where the
  reference uses a length that depends on the source.
- `SHOW GRANTS` after a change to an account is worked out for the accounts whose recorded
  lines the engine can read back (`root@%`, `erp_app@%`); for `root@localhost` (a `PROXY`
  line) and the `mysql.*` accounts (their own dynamic privileges) it is a miss.
- A unique text key is compared by bytes and case, not by the accent-insensitive collation:
  `'é'` then `'e'` are both kept (the reference: 1062). A query the reference answers from a
  secondary index (`SELECT id FROM orders`, after rows are added or with `WHERE id > -1`)
  lists rows by primary key, where the reference lists them by the index.
- `no_index_used` is not reported for a filter on a later column of a composite key
  (`mysql.user WHERE user = …`). The reference's flag for a filter on `information_schema`
  depends on the run (seen set once on a server just started). The slow-query status flag
  (`long_query_time = 0`) is never set.
- Without `CLIENT_DEPRECATE_EOF` the EOF after the column definitions carries no warning count
  where the reference's does (`WHERE id = 'abc'`, `SQL_CALC_FOUND_ROWS`, `FOUND_ROWS()`,
  `SHOW PROFILES`); the count at the end of the result is right.
- `information_schema.COLUMNS` without `ORDER BY` lists a recorded table's columns by name. The
  lab reference does so once it has run a while and by position just after it starts. The
  columns of a table the connection made are listed by position. With `ORDER
  BY` the reference describes the result's columns as those of a temporary table; the engine
  describes them as without it.
- Not computed: an arithmetic result outside `BIGINT` (the reference answers error 1690),
  division, parentheses. A trailing comment after the last `;` of a multi-statement query gets
  no OK of its own; a statement that ends in an open comment is read without it.
- `DROP DATABASE` reports the tables the connection sees.
- The transaction state a tracking client is told is that of a plain transaction: the `R` the
  reference adds for `WITH CONSISTENT SNAPSHOT` is not reported.
- Values of one installation are replayed as they were: `SHOW TABLE STATUS` times and sizes,
  `SHOW BINARY LOGS`, `SHOW OPEN TABLES`, password hashes in `mysql.user` and `SHOW CREATE USER`
  (of the lab passwords), the status counters, `Ssl_server_not_before`/`not_after` (set them to
  the deployment's certificate).
- Under `sql_mode = ''` the reference marks a few `SHOW COLUMNS`/`SHOW INDEX` columns
  `NOT NULL`, and a `SELECT` with `SQL_NO_CACHE` carries one warning; neither is modelled.
- The near-text of the 1064 a miss gets is the whole statement (the second statement of a
  stacked query); the reference, when it refuses a statement, quotes from the token it
  stopped at (the engine does so for the transaction statements it parses, not for `BEGIN
  READ ONLY`).
- Column names of functions are those of the captured spelling (`VERSION()` for `version()`).
- `SET` judges the value of a variable that has a `check` (`variable_checks.py`). A string
  variable without one takes any string (`optimizer_switch='x'`, where the reference refuses),
  and the deprecation warnings some values raise (`sql_mode` without a strict mode, for one) are
  not sent.
- LOAD DATA LOCAL INFILE: the engine never sends the local-infile request (0xFB). The
  reference does not either (its `local_infile` is OFF: 3948), so the bytes agree; on a server
  with `local_infile` ON they would not, and the engine still never asks for a file.
- The RSA key pair, `server_uuid` and the TLS certificate are the deployment's, not the
  reference's (see PROVENANCE.md).
- Character sets: row values are not converted (the persona's values are ASCII);
  `SET NAMES x COLLATE y` describes later results with y, as the reference does.
- Assumed, not captured: early data after the SSL request, the compressed protocol, packets
  above `max_allowed_packet` (closed), `COM_STATISTICS` counters (a snapshot), which
  statements open an implicit transaction (words that name a table), root's exemption from the
  1227 checks for SET SESSION, a SET value other than DEFAULT getting the DEFAULT error.
- Multi-factor authentication is advertised (as the reference does) but not negotiated: the
  community server has no second-factor plugin, so it could not be captured, and the captured
  persona keeps it in `advertised_only`. The exchange is tested with Oracle's `mysql` 8.4.13
  client (`--password2`), not compared with a server; that a client without the capability is
  not asked for factors, and that `COM_CHANGE_USER` asks for them, are assumptions.
- Replication commands: a real MySQL 8.4.13 replica registers with the engine and asks for
  the binary log (`tests/factors_and_replication.rs`); the reference's replies to a
  *privileged* account (registration accepted, log events) were not captured.

### MariaDB 11.8.10 (`tests/fixtures/captured-mariadb-11.8/`)

Read from `mariadb:11.8` (digest in `PROVENANCE.md` there) on 2026-12-21; `overlay.yaml` holds
the persona values taken from the answers. There is **no full captured MariaDB persona**: the
overlay is laid over an illustrative one, so only the extensions are compared.

- `tests/captured_mariadb_11_8.rs` (offline): 11 scenarios (`COM_STMT_BULK_EXECUTE` with and
  without unit results, its errors, a client that did not negotiate it, cached and extended
  metadata, statement id `0xFFFFFFFF`, pipelined prepare and execute, cursors, `COM_MULTI`,
  which the server refuses as an unknown command) compared byte for byte, the login step
  aside; and `parsec` against what that server stored and a client signed.
- `tests/interop_mariadb_capi.rs` (Connector/C from Alpine, image built from
  `tests/docker/capi`): bulk, cursor, cached metadata and direct execution print the same
  as against the real server; `parsec` logs in with the right password and not a wrong one.

Not checked: `MARIADB_CLIENT_PROGRESS` (none is sent), other MariaDB versions, a combined bulk
OK for statements other than `INSERT`/`UPDATE`, warnings in a bulk reply.

### Illustrative personas and interoperability

Verified (tests in this crate):
- **`mysql_async` 0.37.1** (pure Rust, TCP on port 0): caching_sha2 fast path, caching_sha2
  full authentication with RSA key retrieval, native with EOF packets, clear-text plugin over
  TLS (rustls), zlib compression, text queries, prepared statements with binary rows (LONG,
  DATETIME, NULL), OK packets (affected rows, insert id), several result sets, errors.
- **MariaDB `mariadb` client 11.4.14** (Alpine package, in the 70 MB image built from
  `tests/docker`, client only): caching_sha2 after a switch from native with the fast path,
  native, sha256_password over the RSA public-key exchange, caching_sha2 full authentication
  with key retrieval and a fresh switch scramble, TLS with mysql_clear_password /
  sha256_password / caching_sha2, LOCAL INFILE refused with `--local-infile=1` (the client
  never sends the file), wrong password.
- Native and caching_sha2 tokens against independent computations (Python `hashlib`).

The `illustrative-*` fixtures are invented (marked UNVERIFIED) and only exercise the engine.
Behaviours of the engine chosen without a reference capture and not overridden by persona
data: the OK info string is written only when non-empty or with session state; `GLOBAL` is
treated as session (unless an exchange or `set_error` says otherwise); the switch to
mysql_clear_password carries no data; `COM_FIELD_LIST` defaults come from the first recorded
row; `COM_PROCESS_INFO`/`COM_PROCESS_KILL` are answered as `SHOW PROCESSLIST`/`KILL n`
statements (the captured persona refuses them by command byte instead); a failed
`COM_CHANGE_USER` closes the connection; the compressed sequence follows the client's; the
attacker's workstation is the `program_name` attribute and the domain is the database.

Protocol corrections made against the capture (they apply to every persona): `COM_STATISTICS`
is 0x09 (was 0x08, which is `COM_SHUTDOWN`); one session-tracking entry per changed system
variable; the metadata EOF of a result followed by another carries `MORE_RESULTS_EXISTS`;
`org_name` of a `SELECT @@x` column is empty; with query attributes, `COM_STMT_EXECUTE`
carries the parameter count whenever the statement has placeholders; `COM_STMT_FETCH` of an
unknown statement answers `unknown_statement` (`mysql_stmt_fetch`) before the cursor check; a
fatal statement error ends the session.

## Known gaps

A client that left: only the byte budget and a zero time budget are tested, not the passing
of the deadline during a drain. A client that stays but never reads may see the connection
close up to `close_grace_ms` later.

`MARIADB_CLIENT_PROGRESS` (no progress reports are sent). The X Protocol (port 33060) is not
spoken at all, and socket, PAM, LDAP and Kerberos plugins are not offered. `ed25519`
signatures are verified with `ed25519-dalek`, which rejects a non-canonical `S` that
MariaDB's ref10 check may accept. Bulk rows with `DEFAULT`/`IGNORE` reach the responder as
value-less parameters named by their display text; long data sent before a bulk command is
recorded as an upload but not bound to the rows. No binary log events are ever sent. A
further factor is one round: no per-plugin exchange (ed25519 check, fast-auth byte, WebAuthn
registration) is modelled. Cursors are read-only and materialised (the rows the responder
gave, held in memory within `session.cursors` limits); a cursor on a `CALL` with several
results is not opened (the rows go at once). `SELECT @x` evaluates no expression: a variable
set from one is a string. With optional metadata `NONE`, the prepare response leaves out the
definitions by the same rule as results (captured for results, not for a prepare).
Input that the network had not delivered when a connection was reset is lost. Statements past
`limits.max_statements` in one query are only counted.

Of the captured persona: the recorded tables hold one installation's values and writes to them
last as long as the connection; the statement forms listed as not covered above are misses; the rows of the largest
system tables (help texts, time-zone rules) and the views of `sys` but `version` are not
recorded (`mariadb-dump --all-databases` stops there); Connector/NET, the Go and Node drivers
and Connector/ODBC were not compared with the reference (of the connectors: Connector/J,
mysql-connector-python, PyMySQL, `mysql_async` and MariaDB Connector/C through its client).
Connector/J's metadata statements are answered for `northwind_erp`'s `customers` and `orders`
in the exact text of version 26.10.0; another version or database is a miss. The reference
answered on x86_64 here; the persona keeps the `aarch64` values of its first capture, and
`CREATE FUNCTION`/`INSTALL PLUGIN` keep the errno of that capture (0; this x86_64 run: 11).

## Tests

`cargo test`: unit, handshake, auth, query, tls, limits, descriptors, classify_paths,
charsets, robustness proptests including the captured persona, the MySQL and MariaDB captured
replays, factors and replication, `mysql_async` interop, client interop. The captured replays
need nothing; the MySQL one runs live with `RSH_MYSQL_LAB_TARGET`. The container tests skip
without Docker or their image and never pull or reach the internet:

```sh
docker build -t rsh-proto-mysql-cli:1 crates/rsh-proto-mysql/tests/docker        # interop_mysql_cli
docker build -t rsh-proto-mysql-capi:1 crates/rsh-proto-mysql/tests/docker/capi  # interop_mariadb_capi
# factors_and_replication uses mysql@sha256:32e5836c… (client and a replica server)
```

The generated blocks of the captured `exchanges.yaml` are rewritten from a fresh reference by
`tests/fixtures/captured-mysql-8.4.13/gen_statements.py`.

The CLI test uses the MariaDB client's flags. Containers are prefixed `rsh-proto-mysql-` and
removed afterwards. They reach the engine on the host's loopback (`--network host` on Linux).
Oracle's own client is also compared by `real_client.py` (above), not by these tests.
