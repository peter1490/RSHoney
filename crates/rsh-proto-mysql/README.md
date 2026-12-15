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
}
pub struct MyServices;                        // ready-made handler: new(responder).with_*()

pub trait QueryResponder: Send + Sync {
    fn respond<'a>(&'a self, req: &'a QueryRequest<'a>) -> BoxFuture<'a, Answer>;
}
pub struct RecordedResponder;                 // new(Exchanges) / from_yaml(&str) -> Result<_, DescriptorError>
pub struct FallbackResponder; pub struct MissResponder;

pub trait UploadSink { fn open(..) -> BoxFuture<Result<Box<dyn UploadWriter>, SinkError>>; }
pub struct MemoryUploadSink; pub struct NullUploadSink;
pub fn default_classifier() -> Arc<Classifier>;  // heuristics/mysql.yaml
pub mod codec; pub mod auth; pub mod sqltok;     // lossless codec, password helpers, tokenizer
```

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
| `greeting` | **Byte layout** of the initial handshake as a list of items (`u8`/`u16`/`u32`/`hex`/`zeros`/`cstr`/`str` templated, `scramble: [from, to]`, computed fields `conn_id`, `caps_low`, `caps_high`, `caps_ext`, `charset`, `status`, `scramble_len_plus_one`, `default_plugin`); capability names; extended capabilities; charset; status; scramble length and byte range with exclusions; connection-id range; admission check before the greeting or after the response; whether pre-handshake errors carry `#SQLSTATE` |
| `tls` | Non-TLS bytes pipelined after the SSL request: `reject` (optional clear-text error) / `discard` / `carry`. TLS is offered only when the handler has an upgrader |
| `auth` | Plugin named in the greeting; rules (first match on connection type and users → `mysql_native_password`, `caching_sha2_password`, `sha256_password`, `mysql_clear_password`, `reject`, with an error key); switch scramble `same`/`new`; caching_sha2 fast path `never`/`when_verified`; the decoy's RSA key pair (public PEM sent verbatim) |
| `compression` | zlib on/off, minimum length to compress, level |
| `session` | Databases; variables (templated value, read-only, tracked); autocommit; session-tracking switches (schema, state change, system variables); `COM_SET_OPTION` reply (EOF or OK); `COM_STATISTICS` text; parameter column definition sent after a prepare; behaviour of a prepare that misses (`error` / `accept`) |
| `limits` | Payload size and oversized action, attributes kept, statements per query, tokens, prepared statements, parameters, upload cap, total input, event text size, auth rounds |
| `timeouts` | Connect, wait, interactive (each with optional error), session |
| `pacing` | Delay before the login OK, after a failure, per query (range) |
| `clock` | UTC offset for `{now:…}` |
| `errors` | Every error: code, SQLSTATE, templated message, or `raw_hex` (an ERR packet only), `fatal`. Required keys are `REQUIRED_ERRORS`; optional keys used when present: `malformed_packet`, `packets_out_of_order`, `public_key_unavailable`, `shutdown`, timeout keys. Placeholders: `user`, `host`, `database`, `using_password`, `name`, `command`, `statement`, `count`, `expected`, `max`, `plugin`, `value`, `query`, `now`, `now_unix`, `conn_id` |

Validation refuses capabilities the engine does not implement (zstd, optional metadata,
multi-factor authentication), `compress` without zlib, a missing `protocol_41`, unknown error
keys and placeholders, an unparsable key pair, and inconsistent ranges and limits.

## Descriptor (`rsh-mysql-exchanges/1`)

`exchanges[]`: `id`, `match` (`exact` raw text | `normalized` | `normalized_literals` |
`prefix` (normalised) | `pattern` (regex on normalised, captures `{match.N}`)), `when`
(`database`, `user`, `in_transaction`, `variables`, `params` — decided at execute time; a
prepare sees the description), `results[]`: `columns` (catalog, schema, table, org_table,
templated name, org_name, charset, length, type name, flags, decimals) with `rows` (text,
`null`, `{hex}`, `{template}`), or `ok` (affected rows, last insert id, templated info), or
`error` (persona key with variables, or inline code/state/message); `warnings`, `status_add`,
`effects` (`use`, `set`, `begin`, `commit`, `rollback`). `max_rows` (default 10 000).
`session` (optional): transaction verbs, `set` and `use_database` handled by the engine
(default on), `select_variables` (`SELECT @@x [LIMIT n]`) and `show_variables` (`SHOW
[SESSION] VARIABLES [LIKE 'p']`) column definitions. Substitutions: `conn.id`, `conn.peer_ip`,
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
| any, switched away | the initial response for the client's plugin is captured too (decision `reject`) | — |

An empty response is the empty password. A client is never offered a weaker plugin than the
matching rule names; a client without `PLUGIN_AUTH` cannot be switched and is refused.

## What is verified against real software, and what is not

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

**Not verified**: Oracle's `mysql` client (no image locally; run the CLI test with
`RSH_MYSQL_CLI_IMAGE=mysql:8.4 RSH_MYSQL_CLI_BIN=mysql`). Every persona value, greeting
layout, capability set, error code and text, variable and catalogue answer in
`tests/fixtures/` is invented (`illustrative-*`, marked UNVERIFIED). No product profile is
shipped. The heuristics table is a heuristic, not a product profile. Behaviours chosen without
a reference capture: the OK info string is written only when non-empty or with session state;
no session-tracking data in the login OK; metadata EOF carries the result's status; SET
values are stored verbatim (autocommit parsed as a boolean) and `GLOBAL` is treated as
session; `autocommit=0` opens an implicit transaction; the switch to mysql_clear_password
carries no data; unsolicited timeout and shutdown errors use sequence 0; `COM_FIELD_LIST`
defaults come from the first recorded row; `COM_PROCESS_INFO`/`COM_PROCESS_KILL` are answered
as `SHOW PROCESSLIST`/`KILL n` statements; a failed `COM_CHANGE_USER` closes the connection;
the compressed sequence follows the client's; the attacker's workstation is the
`program_name` attribute and the domain is the database.

## Known gaps

Server-side cursors (`COM_STMT_FETCH` answers `cursor_unsupported`), zstd compression,
optional result-set metadata, multi-factor authentication, MariaDB extensions (ed25519 and
parsec plugins, `COM_STMT_BULK_EXECUTE`, metadata caching; extended capabilities are a greeting
field only), replication commands (unknown command), X Protocol, socket/PAM/LDAP/Kerberos
plugins, binary conversion for DECIMAL-as-binary, JSON and geometry types (anomaly + miss),
user variables are not session-tracked.

## Tests

`cargo test` (unit, handshake, auth, query, tls, limits, descriptors, robustness proptests,
mysql_async interop, CLI interop). The CLI test skips without Docker or the image; build the
image once with `docker build -t rsh-proto-mysql-cli:1 crates/rsh-proto-mysql/tests/docker`.
Containers are named `rsh-proto-mysql-cli-<pid>-<n>`, run with `--rm --memory 512m`, one at a
time; the tests never need the internet.
