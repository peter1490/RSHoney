# `postgres` service (feature `svc-postgres`)

Attaches the `rsh-proto-postgres` engine to the farm node. A decoy surface with protocol
`postgres` or `postgresql` (TCP) serves PostgreSQL sessions as the service descriptor
`postgres/<profile name>` says. Every fingerprintable choice comes from a document: the engine
persona, the dialect, the TLS persona and the service descriptor. Nothing is chosen in code
(rule R1). A missing or inconsistent document refuses the decoy version with a message that
names the document, for example `postgres service descriptor postgres/illustrative-gateway:
descriptor postgres/illustrative-gateway is not in the catalogue`. There is no default.

## Public API

```rust
pub fn service() -> Arc<dyn Service>;           // registry entry (name "postgres")
pub struct PostgresService;                     // impl Service
pub mod descriptor { pub struct PgServiceDescriptor; /* + parts, see below */ }
pub const ENGINE: &str = "postgres";            // engine name in events and metrics
```

The rest is private: `responder`, `tables`, `telemetry`, plus `crate::shared::sqlcommon`
(helpers shared with the MySQL service: TLS capture, event queue, credential, command, file
and anomaly events, `SecretGuard` from `shared::credentials`).

## Documents

| Kind | Name from | Content |
|---|---|---|
| `postgres` | profile name | the service descriptor (below) |
| `postgres-persona` | `persona:` | `rsh_proto_postgres::PgPersona`: startup, parameter status, TLS answer, auth rules and SCRAM settings, settings, databases, limits, timeouts, pacing, errors |
| `postgres-dialect` | `dialect:` | `rsh-pg-exchanges/1` recorded exchanges (`RecordedResponder`): version, identity, catalogue queries, function OIDs |
| `postgres-heuristics` | `heuristics:` (optional) | `rsh-sql-heuristics/1` classification table; when absent, the engine's shipped table is used (a mechanism) |
| TLS persona and certificate | surface `tls` block, else descriptor `tls:` | `rsh-tls` persona and certificate template from the decoy persona |

### Service descriptor

```yaml
persona: illustrative-pg-decoy-a        # postgres-persona/<name>
dialect: illustrative-pg-dialect        # postgres-dialect/<name>
heuristics: my-table                    # optional
tls: { tls_persona: illustrative-modern, certificate: db }   # optional; required when the
                                        # persona accepts SSLRequest/direct TLS and the surface
                                        # has no tls block
gss_encryption: { answer: refuse }      # optional; replaces the persona's tls.gssenc:
                                        # refuse | accept { max_token_bytes } | close |
                                        # reply { reply_hex }
captured:                               # statements that would touch the host
  store: [command_execution, file_read, file_write, binary_function_creation,
          extension_creation, outbound_connection]   # classes stored as captured files
  max_statement_bytes: 65536            # stored length per statement
  max_per_session: 32                   # distinct statements stored per session
  rules:                                # first rule whose classes match answers
    - { id: program, classes: [command_execution], answer: { kind: error, key: program_not_permitted } }
    - { id: files, classes: [file_read, file_write], answer: { kind: tag, tag: "COPY 0" } }
    - { id: outbound, classes: [outbound_connection], answer: { kind: recorded } }
limits:
  max_statements: 200                   # Simple statements, Parse, Execute, function calls
  statements_exceeded_error: too_many_statements    # persona error key; the session then ends
actor_state:                            # optional: tables an actor creates
  ttl_secs: 86400
  first_table_oid: 24577
  max_tables: 8
  max_columns: 16
  max_rows: 32
  max_bytes: 16384                      # encoded state per actor (store cap: 64 KiB)
  types: { text: { oid: 25, size: -1 }, integer: { oid: 23, size: 4 } }
  tags: { create: CREATE TABLE, drop: DROP TABLE, insert: "INSERT 0 {rows}", select: "SELECT {rows}" }
  errors: { exists: duplicate_table, unknown_type: undefined_type, full: out_of_space }
  exists_notice: { fields: [[S, NOTICE], [C, "42P07"], [M, "... {name} ..."]] }
  drop_missing_notice: { fields: [[S, NOTICE], [C, "00000"], [M, "... {name} ..."]] }
bridge: { event_queue: 1024, cancel_grace_ms: 2000, credential_wait_ms: 1000 }
```

Error answers get the variables `name` (the first literal target the classifier found: path,
program, host) and `query` (the statement, cut to 1 KiB). Every error key the descriptor names
must exist in the persona. The build checks this.

Build-time checks:
- unknown fields are refused;
- the GSS reply must be hex;
- limits must be non-zero;
- every error key must exist in the persona;
- a persona that accepts TLS needs a TLS persona.

Build-time warnings:
- TLS named but refused by the persona;
- no account for `postgresql`;
- a limit error that is not fatal;
- ALPN offered by the TLS persona;
- actor tables with unbounded sessions.

## Behaviour

- **TLS.** `SSLRequest` and direct TLS go through `shared::tls` (persona upgrader, ClientHello
  stored, `rshoney.tls` event, `tls_upgraded` in the summary).
- **GSSENCRequest.** Without `gss_encryption`, the engine persona's `tls.gssenc` applies.
  `refuse` and `accept` set that field, and the engine answers (`N`, or `G`, then the first
  token is captured as a credential and the session closes). `close` and `reply` have no
  engine setting: the service handles them for the first packet only, emits a `GSSENCRequest`
  db event and ends the session with `gss_encryption_refused`.
- **Authentication.** The engine runs the persona's method per rule: clear text, MD5,
  SCRAM-SHA-256, or -PLUS over TLS. Accept or reject comes from `HoneyAuth`. It holds
  `ProofVerifier`s for:
  - `postgres-md5` (the 4-byte salt, `md5`+hex);
  - `scram-sha-256` and `scram-sha-256-plus` (AuthMessage and ClientProof, with salt and
    iteration count derived from the persona exactly as the engine derives them).

  Accounts must list the service `postgresql`. The engine passes the database as the
  credential domain, so accounts without a domain match any database.
- **Queries.** Statements go through these steps in order:
  1. the statement budget;
  2. captured classes (stored, then the matching rule's answer);
  3. the dialect's recorded exchanges;
  4. the actor's tables;
  5. otherwise the persona's `miss` error.

  A multi-statement query offered whole gets only an exact recording.
- **Actor tables.** These cover `CREATE TABLE [IF NOT EXISTS]`, `DROP TABLE [IF EXISTS]`,
  `INSERT INTO t [(cols)] VALUES (…)[, …]` and `SELECT */cols FROM t`. Only tables the actor
  created are answered from here. Tables are kept in the node's state store under
  `postgres/<actor>/tables` with the descriptor's TTL. `Parse` (describe) changes nothing.
- **Never acted on.** No program is run, no file is opened, no connection is made, no
  extension or function is loaded. The test `postgres_sources_open_nothing_on_the_host` scans
  the shipped code for socket, file and process APIs. Captured statements are stored as bodies
  (role `upload`, label `postgres-statement:<classes>`), and `COPY FROM STDIN` and other upload
  data go to the recording through the engine's upload sink.
- **Cancellation.** `ctx.cancel` triggers the engine's shutdown (the persona's `shutdown`
  error, then close). The engine gets `cancel_grace_ms` to finish, then the session ends with
  the close reason `cancelled`.

## Events

| Engine event | Event |
|---|---|
| startup | `rshoney.db` `StartupMessage`: `client_version`, `application_name`, `database`, `user`, `client_encoding`, `startup_params` in order, the raw packet stored (`startup_packet`) |
| SSL / GSSENC / direct TLS, cancel request, protocol negotiation | `rshoney.db` `SSLRequest`, `GSSENCRequest`, `DirectTLS`, `CancelRequest`, `NegotiateProtocolVersion` |
| TLS handshake | `rshoney.tls` (ClientHello stored) |
| credential | `rshoney.credential`: mechanism `password`/`md5`/`scram-sha-256[-plus]`, `auth_method`, `auth_rule`, `sasl_offered`, `sasl_mechanism`, channel-binding flag and data, `verified`, `honey_account` |
| statement | `rshoney.command`: interface `sql`, `path`, `normalized`, `classes`, `targets`, `outcome`, `error`, `rshoney.response.basis` (`exact` recorded, `class` captured or limit, `synthetic` actor tables, `degraded` miss) |
| bind with parameters | `rshoney.db` `Bind` |
| function call | `rshoney.command` `FunctionCall <oid>` |
| upload, captured statement | `rshoney.file` (via `postgresql`, object stored) |
| anomaly, timeout, event dropped | `rshoney.anomaly` |

**Passwords written in statements** (`… PASSWORD '…'`, connection strings, bound parameters)
are found by the engine, whoever's they are. It cuts them out of the statement
(`'<redacted>'`) and reports each as a credential of its own: mechanism
`postgres_statement`, refused (nothing was checked). An account's password is redacted in that
event too.

**Account passwords.** `SecretGuard` replaces any account's password with `[redacted]`
wherever it would be published. That covers a clear-text credential secret, a role, database
or application name, string literals in statements and in upload statements, and bound or
function parameters. The check asks `HoneyAuth::decide` for each account and service; the
service never reads a password. With MD5 and SCRAM the password never reaches the service at
all. Wrong guesses stay clear in the event for the ingest workers to seal.

## Verified and assumed

- **Verified against a real client:** `psql` 18.7, from the pinned `postgres:18.7-alpine`
  image found locally by tag or digest and never pulled. It connects with
  `sslmode=require`, which negotiates SCRAM-SHA-256-PLUS (with the persona's
  `unverifiable_binding: accept`) and runs `select version()`. A wrong password gets the
  persona's error. Events are checked. The test skips cleanly without Docker or the image.
- **Verified against the test client** (`tests/it/svc_postgres_support`): SCRAM, MD5, clear
  text, TLS, GSS answers, simple query, COPY.
- **Verified against PostgreSQL 18.7 captures** (`tests/it/svc_postgres_captured.rs`): the
  farm serves the captured persona and recorded exchanges of `rsh-proto-postgres`, read in
  place, and the engine's scenario runner replays all 172 scenarios over TCP. Every backend
  message equals the reference's, after the runner's normalisation and one mask (the client
  address shown in error messages). The accounts and the service descriptor of that test are
  illustrative; timing is not compared.
- **Not verified against a reference server:** every other persona, dialect and descriptor
  fixture is `illustrative-*` and invented. Real deployments need captured documents.

## Gaps

- The engine also verifies SCRAM and MD5 proofs itself, via `known_password`. A login
  therefore costs two PBKDF2 runs (bounded by the engine's `MAX_SCRAM_ITERATIONS`).
- The service handles `close` and `reply` only for the first packet; a `GSSENCRequest` after
  an `SSLRequest` refusal goes to the engine, which answers from the persona.
- There is no GSSAPI acceptor: `accept` captures the first token and closes.
- The engine reports the statements of the simple path and of `Parse`, fatal or not, but
  not those of `Execute` (it reported them at `Parse`). On `Execute` the service reports a
  persona-keyed fatal answer itself, so the statement that ends the session is reported
  once on every path (`the_statement_budget_is_reported_once_over_the_extended_protocol`).
  A fatal error written as raw `fields` in a recording and answered to an `Execute` is not
  reported.
- No twin hand-off on a miss. The engine's `Miss`, `LoginComplete`, `Prepared` and
  `SettingChanged` events are not published separately.
- Actor tables understand only the shapes above. `UPDATE`, `DELETE`, joins and `WHERE`
  return the miss error. `COPY t FROM PROGRAM` into an actor table is captured and does not
  fill the table.
