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
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader>;
    fn auth_policy(&self) -> &dyn AuthPolicy;
    fn responder(&self) -> &dyn QueryResponder;
    fn classifier(&self) -> &Classifier;
    fn upload_sink(&self) -> &dyn UploadSink;
    fn admit(&self, conn: &ConnInfo) -> Admission { Admission::Accept }
    fn connection_id(&self, conn: &ConnInfo) -> Option<u32> { None }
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
password path `tls`/`plain`/`rsa{padding}`), `login_complete`, `command` (name + raw body),
`change_user`, `statement` (path, raw, normalised, classification, parameters, outcome),
`miss` (raw, normalised, literal-normalised, parameters, full session state), `file_request`
(LOCAL INFILE path, recorded and refused), `prepared`, `variable_changed`,
`database_changed`, `upload_start`/`upload` (origin, SHA-256, size, stored, truncated),
`anomaly`, `timeout`, `session_end`.

Modules shared verbatim with `rsh-proto-postgres`: `sqltok`, `template`, `upload`,
`classify`, `matcher` (see cross-crate notes below).

## Persona (`MyPersona`, YAML/JSON, `deny_unknown_fields`, `validate()`)

| Section | What it controls |
|---|---|
| `facts` | Free values for templates (`{fact.x}`) |
| `greeting` | **Byte layout** of the initial handshake as a list of items (`u8`/`u16`/`u32`/`hex`/`zeros`/`cstr`/`str` templated, `scramble: [from, to]`, computed fields `conn_id`, `caps_low`, `caps_high`, `caps_ext`, `charset`, `status`, `scramble_len_plus_one`, `default_plugin`); capability names; `advertised_only` (advertised, never negotiated); extended capabilities; charset; status; scramble length and byte range with exclusions; connection-id range; admission check before the greeting or after the response; whether pre-handshake errors carry `#SQLSTATE` |
| `tls` | Non-TLS bytes pipelined after the SSL request: `reject` (optional clear-text error) / `discard` / `carry`. TLS is offered only when the handler has an upgrader |
| `auth` | Plugin named in the greeting; rules (first match on connection type, users and `account: any/known/unknown` → `mysql_native_password`, `caching_sha2_password`, `sha256_password`, `mysql_clear_password`, `client_ed25519` (alias `ed25519`; never the greeting's plugin), `reject`, with an error key and an optional per-rule switch scramble); switch scramble `same`/`new`; caching_sha2 fast path `never`/`when_verified`/`cached` (the handler's cache); error for a client without `PLUGIN_AUTH`; a caching_sha2 token of the wrong length: full authentication or failure; `COM_CHANGE_USER` always switches with a new scramble or only when needed; the decoy's RSA key pair (public PEM sent verbatim); `factors` (multi-factor authentication, at most two: `users`, `plugin`, `data_hex` sent in the `AuthNextFactor` packet, `answer` `password` (checked by the policy) / `token` (accepted) / `refuse`, `error`) |
| `compression` | zlib on/off, zstd on/off (zlib wins when a client asks for both), minimum length to compress, zlib level |
| `session` | Databases and per-user `database_access`; variables (templated value, read-only, tracked, stored value per written value, per-variable error for SET and for `= DEFAULT` with exempt users, warnings per SET); autocommit; `implicit_transaction_words`; session-tracking switches (schema, state change, system variables, schema in the login OK); `COM_SET_OPTION` reply (EOF, OK or end packet); `COM_STATISTICS` text (`{uptime}`); parameter column definition sent after a prepare; behaviour of a prepare that misses (`error` / `accept`); `diagnostics.carry` (warning count of non-statement commands); `cursors` (server-side cursors: `max_open`, `max_bytes`; beyond them the rows are sent at once); `optional_metadata` (`variable`, the `none` values that leave column definitions out, `eof_without_metadata`) |
| `limits` | Payload size and oversized action, attributes kept, statements per query, tokens, prepared statements, parameters, upload cap, total input, event text size, auth rounds |
| `timeouts` | Connect, wait, interactive (each with optional error and an optional session variable that overrides it), session |
| `protocol` | Sequence number of the out-of-order error; refusal of pre-4.1 responses; command byte → error key; error for an empty packet and for a command byte without a body; `COM_INIT_DB` name cut at NUL; capability flags used for the response after TLS (`response` / `ssl_request`); `replication` (`register`, `dump`: `unknown` / `ok` / `eof` / `{error: key}`, for replication commands not in `command_errors`) |
| `charsets` | Collation table (id, character set, name) and character sets (default collation, bytes per character); character sets a client may not name (error key, `{value}`, sent instead of authentication); variables a client collation (handshake byte, `COM_CHANGE_USER`) sets to its character set and to its collation; the results variable whose character set converts string-column metadata (number → results collation, length → characters × bytes per character); linked variables (`character_set_connection` → `collation_connection`). Empty: no change (the earlier behaviour) |
| `pacing` | Delay before the login OK, after a failure, per query (range) |
| `clock` | UTC offset for `{now:…}` |
| `mariadb` | MariaDB extensions, each acted upon only when its extended capability is advertised in `greeting.extended_capabilities`, the greeting clears `long_password`, the client asks for it and the section is set (otherwise the bit stays advertised only, the earlier behaviour): `bulk` (`COM_STMT_BULK_EXECUTE` for `stmt_bulk_operations`: `max_rows`, `error`, `result_set_error`, `insert_id` `first`/`last` for the combined OK, `unit_results` columns with `value` `affected_rows`/`insert_id` for `SEND_UNIT_RESULTS` under `bulk_unit_results`); `extended_metadata` (column definitions carry the responder's `extended_type`/`extended_format`); `cache_metadata` (`metadata follows` byte; `skip_unchanged` leaves out the columns of an execution equal to those the client last received for the statement; `eof_without_metadata`); `last_statement_id` (statement id `0xFFFFFFFF` names the last statement prepared) |
| `errors` | Every error: code, SQLSTATE, templated message, or `raw_hex` (an ERR packet only), `fatal`. Required keys are `REQUIRED_ERRORS`; optional keys used when present: `malformed_packet`, `packets_out_of_order`, `public_key_unavailable`, `shutdown`, timeout keys. Placeholders: `user`, `host`, `database`, `using_password`, `name`, `command`, `statement`, `count`, `expected`, `max`, `plugin`, `value`, `query`, `now`, `now_unix`, `conn_id`, `uptime` |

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
below would answer it (tables that exist on the reference). `max_rows` (default 10 000).
`session` (optional): transaction verbs, `set` and `use_database` handled by the engine
(default on), `select_variables` (`SELECT @@x [AS alias], … [LIMIT n]`, with `typed` column
groups and value maps per variable, and `deprecated` variables that add a warning) and
`show_variables` (`SHOW [SESSION] VARIABLES [LIKE 'p']`, `status_add`) and
`select_user_variables` (`SELECT @x [AS alias], …` from the session: `string` column, and
optional `integer`, `decimal`, `real`, `null` columns chosen by the literal that set the
variable) column definitions. Substitutions: `conn.id`, `conn.peer_ip`,
`conn.peer_port`, `session.user`, `session.database`, `var.*`, `uservar.*`, `fact.*`,
`now:<format>`, `now_unix`, `match.N`, `param.N`, `rows`. Precedence: exact → normalised →
literals → prefix → pattern; a multi-statement query is first offered whole (exact rules
only), then statement by statement. Binary rows (prepared statements) are derived from the
text cells and the column type; a cell that does not fit its type is an anomaly and a miss.

## Credentials

| Plugin | Captured as | Verified |
|---|---|---|
| `mysql_native_password` | `ChallengeResponse{scheme:"mysql_native_password"}`, challenge = scramble, response = 20-byte token, `crackable` = `$mysqlna$<scramble hex>*<response hex>` (hashcat mode 11200) | against `AuthPolicy::known_password` |
| `caching_sha2_password` fast path | `ChallengeResponse{scheme:"caching_sha2_password"}`, `crackable: None` (no standard cracking format) | against `known_password`; fast success only with `fast_auth: when_verified` |
| `caching_sha2_password` full / `sha256_password` | `Plaintext` (or `PlaintextBytes`): over TLS, RSA-encrypted with the persona key (OAEP or PKCS#1 v1.5, only a plaintext that ends in NUL after the scramble XOR is accepted), or clear text on a plain connection (captured, never accepted) | policy decides; a honey account must match |
| `mysql_clear_password` | `Plaintext` | policy decides |
| `client_ed25519` (MariaDB) | `ChallengeResponse{scheme:"client_ed25519"}`, challenge = the 32-byte nonce of the switch, response = the 64-byte signature, `crackable: None`; another length is `PlaintextBytes`, refused | Ed25519 verification with the key derived from SHA-512 of `known_password`; never accepted otherwise |
| any, switched away | the initial response for the client's plugin is captured too (decision `reject`) | — |

An empty response is the empty password. A client is never offered a weaker plugin than the
matching rule names; a client without `PLUGIN_AUTH` cannot be switched and is refused.

## What is verified against real software, and what is not

### Captured persona: MySQL 8.4.13 LTS (`tests/fixtures/captured-mysql-8.4.13/`)

Persona, recorded exchanges, scenarios and the reference's normalised answers, all read from
the Golden Lab reference `mysql-8.4.13` (official image
`mysql:8.4.13@sha256:32e5836c…`, captured 2026-12-16). `PROVENANCE.md` there gives the
commands and, field by field, the capture each value comes from; the values that are assumed
are listed there and marked in the YAML.

**Offline regression** (`tests/captured_mysql_8_4.rs`, plain `cargo test`, no Docker, no lab):
62 scenarios of real client actions (`scenarios.yaml`: logins over TLS and RSA, wrong
passwords, unknown users, every plugin, repeated failures, client-status, recon and connector
statements, scanner and attacker statements as root and as an ordinary account, every
command byte 0x00–0x21, prepared statements, `COM_CHANGE_USER`, out-of-sequence, empty and
oversized packets, idle timeout, the 648 variables read and set, client collations and
`SET NAMES`) are replayed against the engine and compared **byte for byte** with what the
reference sent (`expected.yaml`, 280 KB), after masking only what varies on the reference
itself: scramble, connection id, RSA key, `COM_STATISTICS` counters, `server_uuid`,
`pseudo_thread_id`, `statement_id`, `timestamp`. Result: **61 identical, 1 known difference**
(below); the scramble class (20 bytes in 1..=127, never `$`) and consecutive connection ids
are asserted too. `reset-cache` runs first to empty the reference's authentication cache and
is not compared (its answer depends on earlier connections).

Reproduce against the reference (`lab/up.sh mysql-8.4.13`):
`RSH_MYSQL_LAB_TARGET=127.0.0.1:18150 cargo test --test captured_mysql_8_4 -- --nocapture`
(the same comparison, live: 61 identical + the known difference on 2026-12-16); re-record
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
**18/19 identical** on 2026-12-16 — root and erp_app over TLS (full auth, `FLUSH PRIVILEGES`),
plain with and without `--get-server-public-key`, the cached fast path, `status` (`\s`, with
the client's latin1 handshake), the recon one-liner (`@@version`, `SHOW DATABASES`,
`DATABASE(), USER(), CURRENT_USER()`, `SHOW GRANTS`), wrong password, unknown user, empty root
password, unknown and forbidden database, the attacker statements as erp_app and as root,
`LOAD DATA LOCAL INFILE` with `--local-infile=1`, `--default-auth` native and sha256,
`mysqladmin version status ping`. Not identical: `erp-table` (`SELECT COUNT(*) FROM customers`, a twin's).
Reproduce: `python3 tests/fixtures/captured-mysql-8.4.13/real_client.py <ref host:port>
<engine host:port> <out.json>` with the engine served by `examples/lab_candidate`.
`nmap -sV` gives the same verdict (`MySQL 8.4.13`) for both; `nmap -sV -sC` output is identical
but for the TLS certificate (the deployment's) and the order of the capability list, which
varies from run to run on the reference too.

**Statements, by how they are answered** (captured persona):

| How | Statements |
|---|---|
| Exactly (bytes of the named scenario) | `SELECT @@x [, @@y …] [AS a] [LIMIT n]` for all 648 variables (column type per variable, `variables-select-sweep`); `SHOW [SESSION] VARIABLES [LIKE]` (`show-variables-erp`); `SET [SESSION] x = …` and `= DEFAULT` for every variable, with the per-variable error, warning and tracking (`variables-set-sweep`); `SET NAMES … COLLATE …`, `SET autocommit`, `SET character_set_results = NULL`, `USE` (`session-state-erp`); `SELECT VERSION()`, `DATABASE()`, `USER()`, `CURRENT_USER()`, `select DATABASE(), USER() limit 1` (the client's `status`), `SELECT DATABASE(), USER(), CURRENT_USER()` (`recon-combined-*`), `SELECT 1`, `SELECT 2`, `SELECT @@version_comment, 1`, `SHOW WARNINGS`, `SHOW DATABASES`, `SHOW GRANTS` (root, erp_app), `SELECT user, host FROM mysql.user` and `FLUSH PRIVILEGES` (root), `SELECT LOAD_FILE('/etc/passwd')`, `SET GLOBAL general_log = 'ON'/'OFF'` (root), `BEGIN`/`COMMIT`/`ROLLBACK`, `COM_FIELD_LIST customers`, prepared `SELECT ?` and `SELECT @@version`, every `COM_*` byte; the client collation of the handshake and of `COM_CHANGE_USER` (all 256 handshake bytes swept; ucs2/utf16/utf16le/utf32 refused with 1231) and `SET NAMES`/`SET character_set_*`, with result metadata in the session's character set (`charset-*`) |
| By heuristic (a captured answer generalised by a pattern to other literals) | `… INTO OUTFILE/DUMPFILE` (root 1290 `--secure-file-priv`; erp_app 1227 FILE), `LOAD_FILE` of other paths (NULL), `LOAD DATA INFILE` (root 1290; erp_app 1045), `LOAD DATA LOCAL INFILE` (3948, never a file request), `CREATE FUNCTION … SONAME` (root 1126 with `@@plugin_dir`; erp_app 1044), `INSTALL PLUGIN` (root 1126; erp_app 1142), `SET GLOBAL general_log_file` (root 1231), `SET GLOBAL` by erp_app (1227), `SELECT … FROM mysql.x` by erp_app (1142), `SELECT … FROM <unknown table>` (1146), `COM_FIELD_LIST` of tables that do not exist (1146), a variable set to a value other than `DEFAULT` (the error found for `DEFAULT`) |
| Not covered (a miss: a twin answers; without one the persona's 1064 syntax error, which a real server would not send for a valid statement) | anything on table contents (`customers`, `orders`: rule `existing-tables`), `information_schema`/`performance_schema`/`sys` queries, `SHOW TABLES`/`SHOW CREATE …`/`SHOW STATUS`/`SHOW PROCESSLIST`, other combinations of functions in one select list, other functions (`NOW()`, …), DML, DDL, user and privilege management, stored programs |

**Known and assumed differences** (captured persona):
- `existing-table-erp`: `SELECT COUNT(*) FROM customers` is a miss by design (the twin's).
- LOAD DATA LOCAL INFILE: the engine never sends the local-infile request (0xFB). The
  reference does not either (its `local_infile` is OFF: 3948), so the bytes agree; on a server
  with `local_infile` ON they would not, and the engine still never asks for a file.
- The RSA key pair, `server_uuid` and the TLS certificate are the deployment's, not the
  reference's (see PROVENANCE.md).
- Character sets: row values are not converted (the persona's values are ASCII);
  `SET NAMES x COLLATE y` sets `collation_connection` to x's default collation;
  after `SET character_set_results = NULL` metadata stays as written for utf8mb4 (the server
  would send each column's own character set).
- Assumed, not captured: early data after the SSL request, the compressed protocol, packets
  above `max_allowed_packet` (closed), `COM_STATISTICS` counters (a snapshot), which
  statements open an implicit transaction (words that name a table), root's exemption from the
  1227 checks for SET SESSION, a SET value other than DEFAULT getting the DEFAULT error.
- zstd compression, optional result-set metadata and multi-factor authentication are
  advertised (as the reference does) but not negotiated: the captured persona keeps them in
  `advertised_only`, as none of them was exercised on the reference.
- Built this round with `cargo check` only (no test run, no reference comparison): server-side
  cursors, zstd, optional metadata, `SELECT @x`, binary pass-through of string-typed values,
  replication-command capture and replies, the multi-factor exchange. Their wire shapes follow
  the protocol documentation, not a capture: the cursor open answer (column definitions, then
  the end packet with `CURSOR_EXISTS`, no rows), `LAST_ROW_SENT` only on the fetch that reads
  past the last row, the `metadata_follows` byte after the column count and at the end of
  the prepare OK, the `AuthNextFactor` packet (0x02, plugin, NUL, data).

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

MariaDB: the `parsec` plugin; `MARIADB_CLIENT_PROGRESS` (no progress reports are sent) and
`COM_MULTI`. The MariaDB extensions were written from the MariaDB protocol documentation and
the `auth_ed25519` and `sql_acl.cc` sources (fetched 2026-12), not checked against a running
MariaDB server, and no captured MariaDB persona exists: the bulk reply (sum of affected rows,
which insert id), the unit-results columns, when cached metadata is skipped and the EOF after
it are persona choices with no captured values. The ed25519 key derivation matches the
documentation's `ed25519_password("secret")` example (checked with an independent Python
implementation); signatures are verified with `ed25519-dalek`, which rejects a non-canonical
`S` that MariaDB's ref10 check may accept. Bulk rows with `DEFAULT`/`IGNORE` reach the
responder as value-less parameters named by their display text; long data sent before a bulk
command is recorded as an upload but not bound to the rows. X Protocol; socket, PAM, LDAP and
Kerberos plugins. Replication commands are captured (anomaly, registration password as a
credential) and answered by `command_errors` or `protocol.replication`, but no binary log
events are ever sent. The ed25519 check of a further factor and any per-factor plugin
exchange beyond one round are not modelled. Cursors are read-only and materialised (the rows
the responder gave, held in memory within `session.cursors` limits); a cursor on a `CALL`
with several results is not opened (the rows go at once). `SELECT @x` evaluates no
expression: a variable set from one is a string. With optional metadata `NONE`, the prepare
response leaves out the definitions with the same `eof_without_metadata` rule as results
(not captured).

## Tests

`cargo test` (unit, handshake, auth, query, tls, limits, descriptors, classify_paths,
charsets, robustness proptests including the captured persona, the captured-persona replay,
mysql_async interop, CLI interop). The captured replay needs nothing; its live variant runs
only with `RSH_MYSQL_LAB_TARGET`. The CLI test uses the MariaDB client's flags and skips
without Docker or the image; build the image once with
`docker build -t rsh-proto-mysql-cli:1 crates/rsh-proto-mysql/tests/docker`. Oracle's own
client is compared by `real_client.py` (above), not by this test.
Containers are named `rsh-proto-mysql-cli-<pid>-<n>`, run with `--rm --memory 512m`, one at a
time; the tests never need the internet.
