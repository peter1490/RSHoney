# `mysql` service (feature `svc-mysql`)

Attaches the `rsh-proto-mysql` engine to the farm node. A decoy surface with protocol `mysql`
(TCP) serves MySQL-family sessions as the service descriptor `mysql/<profile name>` says. Every
fingerprintable choice comes from a document: the engine persona (greeting, capabilities,
plugins, errors, timings), the dialect, the TLS persona and the service descriptor. Nothing is
chosen in code (rule R1). A missing or inconsistent document refuses the decoy version with a
message that names the document, for example `mysql service descriptor
mysql/illustrative-gateway: descriptor mysql/illustrative-gateway is not in the catalogue`.
There is no default.

## Public API

```rust
pub fn service() -> Arc<dyn Service>;           // registry entry (name "mysql")
pub struct MysqlService;                        // impl Service
pub mod descriptor { pub struct MyServiceDescriptor; /* + parts, see below */ }
pub const ENGINE: &str = "mysql";               // engine name in events and metrics
```

The rest is private: `responder`, `telemetry`, plus the helpers shared with the PostgreSQL
service (`src/shared/sqlcommon.rs`: TLS capture, event queue, credential, command, file and
anomaly events, `SecretGuard` from `shared::credentials`).

## Documents

| Kind | Name from | Content |
|---|---|---|
| `mysql` | profile name | the service descriptor (below) |
| `mysql-persona` | `persona:` | `rsh_proto_mysql::MyPersona`: greeting (version, capabilities, charset, status, connection ids), auth plugins and per-account rules, `fast_auth`, RSA key, errors, limits, timeouts, pacing, `local_infile_refused` |
| `mysql-dialect` | `dialect:` | `rsh-my-exchanges/1` recorded exchanges (`RecordedResponder`): version, variables, schemata, connector start-up queries |
| `mysql-heuristics` | `heuristics:` (optional) | `rsh-sql-heuristics/1` classification table; when absent, the engine's shipped table is used (a mechanism) |
| TLS persona and certificate | surface `tls` block, else descriptor `tls:` | `rsh-tls` persona and certificate template from the decoy persona |

### Service descriptor

```yaml
persona: illustrative-my-decoy-a        # mysql-persona/<name>
dialect: illustrative-my-dialect        # mysql-dialect/<name>
heuristics: my-table                    # optional
tls: { tls_persona: illustrative-modern, certificate: db }   # optional; required when the
                                        # persona lists the `ssl` capability and the surface
                                        # has no tls block
captured:                               # statements that would touch the host
  store: [command_execution, file_read, file_write, binary_function_creation,
          extension_creation, outbound_connection]   # classes stored as captured files
  max_statement_bytes: 65536            # stored length per statement
  max_per_session: 32                   # distinct statements stored per session
  rules:                                # first rule whose classes match answers
    - { id: server-files, classes: [file_read, file_write], answer: { kind: error, key: file_not_permitted } }
    - { id: pretend, classes: [binary_function_creation], answer: { kind: ok, affected_rows: 1, info: "" } }
    - { id: outbound, classes: [outbound_connection], answer: { kind: recorded } }
limits:
  max_statements: 200                   # COM_QUERY, COM_STMT_PREPARE/EXECUTE, …
  statements_exceeded_error: too_many_statements    # persona error key; the session then ends
bridge: { event_queue: 1024, cancel_grace_ms: 2000, credential_wait_ms: 1000 }
server:                                 # optional: what one server process keeps
  first_connection_id: 9                # first connection id after a start; each connection
                                        # takes the next (absent: the persona's range)
  auth_cache_capacity: 1024             # caching_sha2_password cache (persona fast_auth:
                                        # cached); FLUSH PRIVILEGES empties it
```

Error answers get the variables `name` (the first literal target the classifier found) and
`query` (the statement, cut to 1 KiB). Every error key the descriptor names must exist in the
persona. The build checks this.

Build-time checks:
- unknown fields are refused;
- limits and bridge sizes must be non-zero;
- captured rules need classes and unique ids;
- every error key must exist in the persona;
- the persona must validate;
- a persona that lists `ssl` needs a TLS persona.

Build-time warnings:
- TLS named but the persona does not list `ssl`;
- no account for `mysql`.

## Behaviour

- **Handshake.** The greeting comes from the persona, with version, capabilities, charset,
  status, connection id range and scramble length. The `ssl` capability is offered only when a
  TLS persona is bound. With a `server` section the connection ids are one counter per decoy
  (shared by its surfaces, kept across rebuilds, reset by a node restart like a server
  restart) and the `caching_sha2_password` cache is the decoy's, so a second login of a
  cached account takes the fast path as on a real server.
- **RSA key.** A persona that carries a key pair says the product has one; that key is a lab
  key and is never served. Each decoy gets its own pair of the same size (`keys.rs`),
  generated on first use and kept under the node's state directory (kept kind
  `mysql-rsa-key`), so it survives rebuilds and restarts. An unreadable kept key fails the
  build with the item to remove.
- **TLS.** The SSL request goes through `shared::tls`. The persona upgrader stores the
  ClientHello, emits an `rshoney.tls` event and sets `tls_upgraded` in the summary.
- **Authentication.** The engine runs the persona's plugin per account rule:
  `mysql_native_password`, `caching_sha2_password` (fast path, then full auth over TLS or
  RSA), `sha256_password` and `mysql_clear_password`. Accept or reject comes only from
  `HoneyAuth`. It holds `ProofVerifier`s for:
  - `mysql_native_password`: SHA1 scramble;
  - `caching_sha2_password`: the SHA-256 fast-path scramble.

  Both compare in constant time against the engine's own response helpers. Clear-text
  paths (full auth, `sha256_password`, `mysql_clear_password`) reach `HoneyAuth` as a
  plaintext secret. Accounts must list the service `mysql`. The engine passes the requested
  database as the credential domain and `program_name` as the workstation.
- **Commands.** `COM_QUERY`, `COM_STMT_PREPARE`, `COM_STMT_EXECUTE` and `COM_FIELD_LIST` are
  answered by the engine from the responder below. `COM_PING`, `COM_INIT_DB`,
  `COM_CHANGE_USER`, `COM_QUIT` and the other commands get the persona's answers.
- **Queries.** Statements go through these steps in order:
  1. a multi-statement query offered whole gets only an exact recording;
  2. the statement budget (persona error; then the session ends);
  3. captured classes (stored, then the matching rule's answer: persona error, OK packet or
     recording);
  4. the dialect's recorded exchanges;
  5. otherwise the persona's `miss` error. A miss after a honey login, on a decoy whose
     policy grants a twin, qualifies the actor for the twin on its next connection
     (`TwinManager::qualify_actor`); `twins.stream` listing `mysql` then hands that
     connection over from its first byte. An answer the dialect marks `escalate` (recorded
     table rows, statements that write) qualifies the actor the same way, under its own
     reason.
- **LOCAL INFILE is never requested.** The service never sends the `0xFB` file request,
  whatever the client announces. `LOAD DATA LOCAL INFILE` gets the persona's
  `local_infile_refused` error and a `LocalInfileRequest` db event with `refused: true`. The
  proptest `the_service_never_asks_the_client_for_a_local_file` checks this on the wire for
  arbitrary statements.
- **Never acted on.** No program is run, no file is opened or written, no UDF or plugin is
  loaded, and no connection is made. That covers `INTO OUTFILE`/`DUMPFILE`, `LOAD_FILE`,
  `CREATE FUNCTION … SONAME`, `INSTALL PLUGIN/COMPONENT`, `sys_exec` and `CREATE SERVER`. The
  test `mysql_sources_open_nothing_on_the_host` scans the shipped code for socket, file and
  process APIs. Captured statements are stored as bodies (role `upload`, label
  `mysql-statement:<classes>`) with an `rshoney.file` event. Uploads the engine hands over go
  to the recording under `mysql-upload:<label>`.
- **Cancellation.** `ctx.cancel` triggers the engine's shutdown (the persona's `shutdown`
  error, then close). The engine gets `cancel_grace_ms` to finish, then the session ends with
  the close reason `cancelled`. The statement budget ends it with `statement_limit`.

## Events

| Engine event | Event |
|---|---|
| SSL request | `rshoney.db` `SSLRequest` |
| TLS handshake | `rshoney.tls` (ClientHello stored) |
| handshake response | `rshoney.db` `HandshakeResponse`: `client_version` (connector name and version from attributes), `application_name` (`program_name`), `database`, `user`, `capabilities` and names, unadvertised bits, `max_packet`, `charset`, `plugin`, `attributes` in order, filler and trailing anomalies, the raw packet stored (`handshake_packet`) |
| credential | `rshoney.credential`, one per login: mechanism = plugin, `verified`, `password_path` for clear-text paths (`tls`, `plain`, `rsa`), auth switch and public-key request folded in, `honey_account`. What the client sent for its own plugin before the server asked it to switch is `initial_response` on the same event (`plugin`, `kind`, `verified`, `challenge`; the response itself is a restricted object with `access: credential`, or `secret_redacted` when it is an account's password) |
| other command | `rshoney.db` `COM_PING`, `COM_INIT_DB`, `COM_CHANGE_USER`, … (unknown ones kept as `command_0x..`) |
| statement | `rshoney.command`: interface `sql`, `normalized`, `classes`, `targets`, `outcome`, `error`, prepared `params`, `rshoney.response.basis` (`exact` recorded, `class` captured, limit or refusal, `degraded` miss) |
| LOCAL INFILE attempt | `rshoney.db` `LocalInfileRequest` (`kind`, `path`, `refused: true`) |
| upload, captured statement | `rshoney.file` (via `mysql`, object stored) |
| anomaly, timeout, event dropped | `rshoney.anomaly` |

**Account passwords.** `SecretGuard` replaces any account's password with `[redacted]`
wherever it would be published:
- a clear-text credential secret;
- user, database, program and connector names;
- attribute values;
- command arguments;
- string literals in statements, using the engine's MySQL tokenizer;
- prepared parameters.

The check asks `HoneyAuth::decide` for each account; the service never reads a password. With
the scramble plugins the password never reaches the service at all.

**Passwords written in statements** (`IDENTIFIED BY`, `SET PASSWORD`, `…_PASSWORD=`) are found
by the engine, whoever's they are. It cuts them out of the statement (`'<redacted>'`) and
reports each as a credential of its own: mechanism `mysql_statement`, refused (nothing was
checked), `password_path: statement`. An account's password is redacted in that event too.

## Verified and assumed

- **Verified against the test client** (`tests/it/svc_mysql_support`), which builds the wire
  packets from the protocol documentation. It covers:
  - the greeting;
  - SSL request and TLS;
  - native and caching_sha2 scrambles;
  - full auth with a clear password over TLS;
  - auth switch, `sha256_password` and `mysql_clear_password`;
  - `COM_QUERY`, `COM_PING` and `COM_QUIT`;
  - OK, ERR and result-set parsing.
- **Not run here: a real MySQL-family client.** The test `a_mysql_family_cli_logs_in_and_queries`
  uses the engine's `rsh-proto-mysql-cli:1` image (MariaDB client; build it with
  `docker build -t rsh-proto-mysql-cli:1 crates/rsh-proto-mysql/tests/docker`, or set
  `RSH_FARM_MYSQL_IMAGE` and `RSH_FARM_MYSQL_BIN`). It skips cleanly when the image is absent,
  and it was absent on the development machine, so the farm service has no real-client
  evidence yet. The engine's own interop test covers the protocol.
- **Not verified against a reference server:** every persona, dialect and descriptor fixture
  is `illustrative-*` and invented. Real deployments need captured documents.

## Gaps

- What an actor writes is kept by the engine for one connection only (with a descriptor that
  has a `catalog` section, as `captured-mysql-8.4.13` does): the tables, rows, accounts and
  grants are gone on the next one. The PostgreSQL service keeps them per actor.
- The response sent before a plugin switch is not a credential event of its own, so it is not
  counted or matched as one; offline cracking of it needs the stored object and the challenge.
- The engine also verifies scrambles itself, via `known_password`, so each attempt is
  checked twice. This is cheap: SHA1/SHA-256 only.
- Error answers and captured-file names now use the classifier's path targets first (`INTO
  OUTFILE '/path'`, `LOAD_FILE('/path')`), then its first literal target.
- A miss hands the actor to a twin only on its next connection: the engine has no
  mid-session takeover point. Prepared-statement paths are covered only by the
  arbitrary-bytes proptest, not by a scripted test.
- The connection counter and the auth cache are in memory: a node restart resets them (as a
  server restart does), a rebuild does not.
