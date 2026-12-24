# rsh-proto-postgres

Persona-driven server engine for PostgreSQL-family decoys (frontend/backend protocol 3). It
speaks the wire protocol byte for byte as a persona describes it, captures every credential,
statement, upload and anomaly, and contains **no database**: statements are answered by a
`QueryResponder` (recorded exchanges by default) and everything else is reported as a *miss*
for another component (a database twin) to take over. It never binds or listens, never opens
a file or an outbound connection, and never executes anything the client sends.

## Public API

```rust
pub async fn serve_connection(
    io: impl rsh_base::Io, conn: ConnInfo, persona: Arc<PgPersona>,
    handler: Arc<dyn PgHandler>, env: Arc<dyn Env>,
) -> Result<PgSummary, PgError>;              // Err only for an invalid persona

pub trait PgHandler: Send + Sync + 'static {
    fn on_event(&self, conn: &ConnInfo, event: &PgEvent);
    /// A credential event: `false` when it could not be kept, and the engine then cuts its
    /// password from nothing. Default: `on_event`, kept.
    fn on_credential(&self, conn: &ConnInfo, event: &PgEvent) -> bool;
    /// Awaited before the next message, within a bound: a caller whose queue is full slows
    /// the client here instead of dropping credentials. Default: at once.
    fn wait_for_room(&self) -> BoxFuture<'_, ()>;
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader>;
    fn auth_policy(&self) -> &dyn AuthPolicy;
    fn responder(&self) -> &dyn QueryResponder;
    fn classifier(&self) -> &Classifier;
    fn upload_sink(&self) -> &dyn UploadSink;
    fn admit(&self, conn: &ConnInfo) -> Admission { Admission::Accept }
    fn backend_pid(&self, conn: &ConnInfo) -> Option<u32> { None }
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;
    // GSSAPI / SSPI token exchange (NTLM, SPNEGO); None: tokens are captured, policy decides
    fn token_exchange(&self) -> Option<&dyn TokenExchangeFactory> { None }
    // Cancel routing: key announced, session ended, CancelRequest received (any connection),
    // and the future that completes when this session's statement is cancelled
    fn on_backend_key(&self, conn: &ConnInfo, pid: u32, secret: &[u8]) {}
    fn on_backend_end(&self, conn: &ConnInfo, pid: u32) {}
    fn on_cancel_request(&self, conn: &ConnInfo, pid: u32, secret: &[u8]) {}
    fn cancel_signal(&self, conn: &ConnInfo) -> BoxFuture<'_, ()>;   // default: never
}
pub struct PgServices;                        // ready-made handler, builder methods with_*(),
                                              // with_token_exchange(Arc<dyn TokenExchangeFactory>),
                                              // with_cancel_registry(Arc<CancelRegistry>)
pub struct CancelRegistry;                    // new(capacity); register / unregister / cancel /
                                              // signal(session_id): shared by all connections

pub trait QueryResponder: Send + Sync {
    fn respond<'a>(&'a self, req: &'a QueryRequest<'a>) -> BoxFuture<'a, Answer>;
    fn function_call<'a>(&'a self, req: &'a FunctionRequest<'a>) -> BoxFuture<'a, FunctionAnswer>;
}
pub struct RecordedResponder;                 // new(Exchanges) / from_yaml(&str) -> Result<_, DescriptorError>
pub struct FallbackResponder; pub struct MissResponder;
pub struct ServerFiles;                       // the `server_files` section of a descriptor
pub fn parser_refusal(query: &str) -> Option<ParserRefusal>;   // what the lexer and the
                                              // end-of-input check refuse, and where
pub fn is_cursor_view(query: &str) -> bool;   // a `pg_cursors` query the engine answers

pub trait UploadSink { fn open(..) -> BoxFuture<Result<Box<dyn UploadWriter>, SinkError>>; }
pub struct MemoryUploadSink; pub struct NullUploadSink;
pub fn default_classifier() -> Arc<Classifier>;  // heuristics/postgres.yaml
pub fn types::text_to_binary(type_oid: u32, text: &[u8]) -> Option<Vec<u8>>;
pub fn codec::parse_oauth_initial(data: &[u8]) -> Option<&[u8]>;   // RFC 7628 `auth` value
```

Events (`PgEvent { seq, elapsed_ms, kind }`, serde, tagged `type`): `session_start`,
`encryption_request`, `tls_upgrade`, `cancel_request`, `client_startup` (options in order and
raw packet), `protocol_negotiated`, `auth_method`, `sasl_negotiation` (mechanism, GS2 flag,
channel-binding data), `credential` (`rsh_base::CapturedCredential` + decision + verified),
`login_complete`, `statement` (raw, normalised, classification, outcome), `miss` (raw,
normalised, literal-normalised, bound parameters, full session state), `prepared`, `bound`,
`function_call`, `setting_changed`, `upload_start`/`upload` (origin, SHA-256, size, stored,
truncated), `anomaly`, `timeout`, `unanswered`, `session_end`.

A statement's outcome is `not_run` when it was received and not run: an earlier statement of
the same `Query` failed, the message was skipped after an error in the extended protocol, or
the client was gone.

### A client that leaves

A client may send everything at once and close, or reset. A reply that cannot be written does
not end the session: `unanswered` is emitted before the first record of what follows, and what
had been sent is read and recorded, within `limits.close_grace_ms` (default 2000) and
`limits.close_grace_bytes` (default 256 KiB). Nothing is written, asked of the responder or
applied:

- statements are `not_run`; `Parse` keeps the statement so that `Bind` values are recorded. A
  statement of the extended protocol is recorded once: at its `Execute`, or, never executed, at
  the end of the session;
- a `function_call` says `answered: false`; `COPY` data is kept as one upload;
- passwords are reported as credentials, and uploads are kept;
- an unfinished `Query` or `Parse` is recorded with an `anomaly` (`malformed`);
- an authentication round that would need an answer from the client ends the exchange.

When the server ends the session itself, what it had already received behind the startup is
recorded the same way, without reading more.

Modules of common origin with `rsh-proto-mysql`: `sqltok` (tolerant tokenizer with
`Dialect::POSTGRES`/`MYSQL`, statement splitter, normaliser), `template`, `upload`,
`classify`, `matcher`. `template` and `matcher` are the same text in both crates; the others
have diverged, so a fix in one is not in the other.

## Persona (`PgPersona`, YAML/JSON, `deny_unknown_fields`, `validate()`)

| Section | What it controls |
|---|---|
| `facts` | Free values for templates (`{fact.version}`) |
| `protocol` | Minor versions offered, whether `NegotiateProtocolVersion` is sent and whether it carries the whole version (`negotiate_full_version`), default parameter type, `ParameterStatus` after a `SET` that changes nothing (`report_unchanged_settings`), tag of a resumed portal (`resumed_portal_tag`: `total` / `last_batch`) |
| `startup` | Packet size bounds and what to do outside them, identifier truncation, special options, unknown-option error, **ParameterStatus list in order** (templated), backend key pid range and secret length (by protocol minor: `secret_len_by_minor`) |
| `startup.replication` | Values (physical / logical / off, invalid-value error); `role_denied_error` with `roles` (superusers always may); on replication connections `extended_query_error` and `function_call_error`; on physical ones `physical_sql_error` for SQL, `commands` (the only first words offered to the responder, besides `SHOW`; on any replication connection a command word that is not upper case is left unanswered, as the replication grammar is case-sensitive) and `physical_settings` (values a connection without a database starts with). Each unset key leaves that refusal off |
| `tls` | SSLRequest answer, direct TLS (+ required ALPN), early data after the request (`reject` with error / `discard` / `carry`), repeated-request error or refusal (`refuse_repeated_requests`), GSSENCRequest answer (`gssenc.answer`: `refuse` = `N`, `accept` = `G`, then the token length is read and the connection closed: there is no GSSAPI acceptor) |
| `auth.rules` | First match wins on connection type, databases, users, physical replication (`replication`) → `trust`, `reject`, `password`, `md5`, `scram-sha-256`, `gss`, `sspi`, `oauth`, with an optional error key |
| `auth.scram` | Iterations (≤ 100 000), salt length, **per-decoy salt seed** (stable mock salts for unknown users), nonce length, mechanisms offered without/with TLS, `tls_server_end_point` hash (hex, RFC 5929 digest of the decoy certificate), policy when the binding cannot be verified, `saslprep` (RFC 4013 on known passwords before key derivation; falls back to the raw bytes as PostgreSQL does) |
| `settings` | Every GUC the decoy knows: templated initial value (per user: `per_user`), read-only, reported, error for `SET` (`set_error`, unless `startup_allowed` at startup), error for roles not in `superusers` (`non_superuser_error`) and for their `SHOW` (`show_error`), keyword grammar (`keywords`: slots, canonical spellings, implied values, invalid / syntax / conflict errors), value check (`check`: `kind` of `bool`, `integer`, `real`, `enum`, `names`, `encoding`, `timezone`, `list`, `keywords`, `ascii` or `string`, with `unit`, `min`, `max`, `values`, `aliases`, `keep`, `error`; numbers shown without unit (`plain`), extra bounds (`limit`, `nonzero_min`, `limit_error`), zero standing for the system's value (`zero_default`), values silently not taken (`ignored_above`); texts cut with a notice (`max_bytes`, `truncated_notice`), list elements (`items`, `item_error`), keyword lists (`list_error`), allowed `characters`, `empty_error`, exact names (`exact`); values checked and not kept (`write_only`), `reset_error`, time zone `offset_error` and `seconds_error`, encoding names refused with an error of their own (`refused`)). A checked value is shown in its canonical form (`1000` → `1000kB`, `1024` → `1MB`) or refused with the server's error |
| `superusers`, `custom_settings` | Roles with the superuser attribute; whether dotted (extension) setting names are accepted |
| `list_settings`, `too_many_values_error` | The settings `SET name TO a, b` takes a list for; the error when another is given one. Unset: no check |
| `databases`, `database_errors` | Databases that exist; databases refused after authentication, with their error |
| `limits` | Message size per type class, auth message size and its own action (`auth_oversized`), oversized action, engine buffer bound and whether a message over it but within the product limit is drained (`engine_drain`), startup options, fields, statements per query, tokens, prepared statements, portals, upload cap, total input, event text size, `close_grace_ms` and `close_grace_bytes` (what is still read from a client that left) |
| `timeouts` | Authentication, idle, idle-in-transaction (each with optional error), session |
| `pacing` | Delay before AuthenticationOk, after a failure, per query (range) |
| `clock` | UTC offset for `{now:…}` |
| `cursors` | SQL cursors (`DECLARE`/`FETCH`/`MOVE`/`CLOSE`, `Execute` with a row limit on a cursor's portal): tags, errors (missing for `FETCH` and, if different, for `CLOSE`; exists; outside a block; reading backwards on `NO SCROLL` and, if different, rewinding; not a query, with `{token}` and `{position}`), whether `SCROLL` is the default, `max_cursors`; `forward_only_views` (a cursor over one, unsorted and without `SCROLL`, cannot go back); `current_of` (`UPDATE`/`DELETE … WHERE CURRENT OF` by a superuser: tags, including those for a row the transaction has already deleted (`gone_update_tag`, `gone_delete_tag`), errors, the indexed columns that keep a sorted scan updatable, the user tables and their columns (`relations`, with the errors for an unknown relation or column), the error for a cursor held over from a finished transaction (`held_error`)); `view` (`pg_cursors`: table OID, columns, time format). Absent: cursor statements go to the responder |
| `transactions` | Transaction characteristics (`BEGIN` / `SET TRANSACTION` / `SET SESSION CHARACTERISTICS` options, `AND CHAIN`): the errors for changing them after a query, and what a read-only transaction (`writes`) or an explicit block (`not_in_block`) refuses, as statement rules: leading words (with `skip_words` passed over), words that must (`has`), must not (`unless`) appear or appear outside parentheses (`top`), nothing else behind them (`exact`), a function call with the column it is described with; `unanswered` rules apply only when the responder has no answer. `Parse` accepts a refused statement and `Execute` refuses it. Absent: the options are ignored |
| `connection_slots` | `full_error` (before authentication) and `reserved_error` (after it, for roles not in `superusers`): the engine counts the connections served with this persona against its `max_connections` and `superuser_reserved_connections` settings. Replication connections do not count. Absent: admission is the handler's (`PgHandler::admit`) |
| `roles` | Settings that follow `SET ROLE` / `SET SESSION AUTHORIZATION`: `role_setting` (value: the role or `no_role_value`), `session_setting`, `follow_role` (re-rendered from `per_user` for the new role). `switching`: the engine answers those statements itself (roles that exist, `members`, three errors, tags). Absent: the responder answers them |
| `auth.gss` | GSSAPI/SSPI methods: whether tokens go to the handler's token exchange, most tokens, largest token message |
| `auth.oauth` | `oauth` method: `error_result`, the RFC 7628 JSON sent to a client with no token or a refused one (a template: write its braces `{{` `}}`), and the largest token message |
| `errors` | Every error: ordered fields (`S V C M D H P R …`, templated), raw bytes, or a pre-3.0 text (`legacy`); `fatal`. Required keys in `REQUIRED_ERRORS`; optional keys and their fallbacks in `OPTIONAL_ERRORS` |

Every field added for PostgreSQL 18.7 has a serde default that keeps the earlier behaviour.

### Statement texts

A statement is first scanned as PostgreSQL's lexer would: an unterminated string, quoted
identifier, comment or dollar quote, a zero-length identifier, junk after a number and an
unbalanced parenthesis are answered with their own `errors` keys (`lex_*`, `syntax_error`,
`syntax_error_end`; variables `{token}`, `{position}` in characters). A statement the responder
does not know that stops in the middle (`SELECT 1 +`, `SELECT * FROM`, `UPDATE`) gets
`syntax error at end of input` instead of the miss error. Without those keys the miss error is
sent as before. Operators are split as `scan.l` splits them (`=-1` is `=` and `-1`), and strings
separated by a new line are one string. The escapes of `E'…'` strings are decoded (`\x`,
octal, `\u`, `\U`), and an incomplete Unicode escape, a surrogate without its pair and a zero
byte are refused (not every text and position matches, see Known gaps). `SHOW`, `RESET`,
`FETCH`, `MOVE` and `CLOSE` with a missing or an extra word are syntax errors.

### Transactions

Settings, custom settings, `SET ROLE` and `SET SESSION AUTHORIZATION` follow the transaction:
`ROLLBACK` or an error undoes them, `SET LOCAL` ends with the block, and outside a block
`SET LOCAL` only warns (`set_local_no_transaction`). `ParameterStatus` goes out before
`ReadyForQuery` and only for a value that changed (unless `report_unchanged_settings`). `RESET`
returns to what the startup packet set. A cursor or `SET LOCAL` in a `Query` of several
statements counts as inside a block.

## Descriptor (`rsh-pg-exchanges/1`)

`exchanges[]`: `id`, `match` (`exact` raw text | `normalized` | `normalized_literals` |
`prefix` (normalised) | `pattern` (regex on normalised, captures `{match.N}`)), `when`
(`transaction`, `database`, `user` (the current role), `settings`, `params`, `connection`:
`normal` / `physical` / `logical` replication), `param_types`, `results[]` (notices,
columns with table OID/column/type OID/size/modifier, rows of text / `{hex}` / `{template}` /
`{text, binary_hex}`, tag, `empty_query`, error by key or inline, effects, `copy_in`,
`copy_out`, `copy_both`: CopyBothResponse, server data, client data to the upload sink until
CopyDone, optional tag). `session` rules: SET/RESET/SHOW (column naming), transaction verbs and their tags,
notices for BEGIN-in-block and COMMIT-outside (per verb: `transactions[].no_transaction_notice`),
`reserved_words` (with them `SET name = …` takes only words that are not reserved, strings and
signed numbers). `functions[]` for fast-path calls. `server_files` answers `pg_read_file`,
`pg_read_binary_file`, `pg_ls_dir` and `lo_import` for superusers from recorded directory
listings, file contents, unreadable paths and error forms, and refuses a length above
`max_length`; a path the recordings do not decide is left to the exchanges or is a miss. Substitutions:
`conn.pid`, `conn.peer_ip`, `conn.peer_port`, `session.user`, `session.current_user`,
`session.session_user`, `session.database`, `setting.*`,
`fact.*`, `now:<format>`, `now_unix`, `match.N`, `param.N`, `rows`. Precedence: exact →
normalised → literals → prefix → pattern; a multi-statement query is first offered whole
(exact rules only), then statement by statement.

## Credentials

| Method | Captured as | Verified |
|---|---|---|
| `password` | `Plaintext` (or `PlaintextBytes`) | policy decides |
| `md5` | `ChallengeResponse{scheme:"postgres-md5"}`, `crackable` = `$postgres$<user>*<salt hex>*<hash hex>` (hashcat mode 11100) | against `AuthPolicy::known_password` |
| `scram-sha-256[-plus]` | `ChallengeResponse{scheme:"scram-sha-256[-plus]"}`, challenge = AuthMessage, response = ClientProof; `crackable: None` (no standard cracking format) | proof checked against `known_password`; server signature sent only on success |
| `gss`, `sspi` | NTLM / SPNEGO tokens: through the handler's `TokenExchangeFactory` (its credential and decision); other tokens (Kerberos): `ChallengeResponse{scheme:"gss-kerberos"…, response = token}` | exchange or policy |
| `oauth` (OAUTHBEARER) | mechanism `oauthbearer`, the bearer token as `Plaintext` (or `PlaintextBytes`), cut to `max_event_bytes`. A discovery request (empty `auth`) records no credential | policy decides; the token is not validated |
| GSSENCRequest accepted | first token as `ChallengeResponse{scheme:"kerberos"/"spnego"/…}`, rejected | no |

Accept requires both the policy and a successful verification for challenge-response methods.

### Passwords written in statements

`secrets::find` finds the passwords a statement sets (`IDENTIFIED …`, `…password = '…'`, and
connection strings and URLs inside strings). The engine reports each one as a credential and,
when `on_credential` kept it, cuts it from its events. Literals are decoded as the manuals describe: `E'…'` escapes, `U&'…'`
with `UESCAPE`, character set introducers (`_utf8mb4'…'`) and hexadecimal. In `E'…'` a
surrogate pair is not joined and escapes in a continued line are not decoded, so a password
reported for such a literal differs from the server's (it is still cut from the events). An unquoted value
ends at a space in a libpq connection string, at `;` in an ODBC one and at `&` in a URL query.
These rules were not compared with a server.

A caller that takes other text from a statement (a target, a file name, an object name) cuts it
with `Found::cut_value`. A string continued over lines or comments, as the server joins it, is one password.
A part of a concatenation (`'a' || 'b'`, `CONCAT(…)`) is not read as one: nothing is reported
and nothing cut. A password written another way is not found.

## What is verified against real software, and what is not

### Clients

`tokio-postgres` 0.7 logs in with SCRAM-SHA-256, MD5, clear-text and SCRAM-SHA-256-PLUS over
TLS (`tokio-postgres-rustls`), runs simple and prepared queries with binary results and COPY
FROM STDIN, moves SQL cursors and switches roles over both query protocols, and cancels a
waiting statement with its cancel token (`tests/session_features.rs`). `psql` 18 (official
`postgres:18-alpine` image, client only) logs in the same ways, uses `\bind` and `\copy`, runs
the cursor and role statements, shows the replication refusals, and for `oauth` reads the error
result and goes on to fetch the discovery document it names (no issuer exists, so no token is
ever sent by a real client). SCRAM against the RFC 7677 vector; MD5 against an independent
computation. GSSAPI and replication refusals are tested with hand-made protocol messages; no
Kerberos client was run.

### PostgreSQL 18.7: `tests/fixtures/captured-postgres-18.7/`

The only captured product profile. `persona.yaml`, `exchanges.yaml` and `binary-types.json`
hold values read from the answers of PostgreSQL 18.7 (official `postgres:18.7-alpine3.25`
image, lab reference `postgres-18.7`); `PROVENANCE.md` gives the image digest, the dates, the
commands and what each value comes from. Verified, in process and without Docker
(`tests/captured_postgres_18_7.rs`):

- **896 scripted conversations**: every backend message is byte for byte the same as the
  reference's, after masking only what the reference varies itself (SCRAM nonce, salt and
  signature; BackendKeyData; version strings naming the CPU; a few object identifiers; the
  system identifier and WAL position of the replication commands). They are `scenarios.yaml`
  (225), `gaps-scenarios.yaml` (26), `session-scenarios.yaml` (18),
  `server-files-scenarios.yaml` (7), `replication-scenarios.yaml` (6),
  `file-limits-scenarios.yaml` (1), `families-scenarios.yaml` (2), `families-probe.yaml`
  (2: statements with names no exchange was derived from; the families were corrected from its
  differences, so it guards them and does not measure them) and `other-role-scenarios.yaml`
  (609, most of one statement: the statements of the other files sent by the role, database
  and block state that had not sent them). The `gaps`, `server-files`, `session` and
  `file-limits` sessions were written from differences between the engine and the reference,
  and the engine was changed until they matched: they guard those behaviours and do not
  measure fidelity.
  Covered:
  - start-up: SSLRequest (`N`), GSSENCRequest (`G`, then the token length), both repeated,
    protocol 2.0, 3.0, 3.1, 3.2, 3.9, 4.0 and `_pq_.` options, CancelRequest, startup packet
    length bounds, missing terminator, no user, unknown options, GUC and `-c` options of each
    setting context, every `replication` value, template databases, unknown role and database;
  - authentication: SCRAM-SHA-256, wrong password, unknown role, wrong mechanism, `-PLUS`
    without TLS, channel-binding flags, authzid, wrong nonce, malformed and oversized messages;
  - after login: `ParameterStatus`, `SHOW` / `SHOW ALL` per role, `SET` / `RESET` of every
    setting context, the psql catalogue queries, the attack statements (`COPY … PROGRAM`,
    `CREATE EXTENSION`, `lo_*`, `pg_read_file`, `ALTER USER`, C functions), COPY, transaction
    verbs, errors inside a block, `SET` / `SET LOCAL` across `ROLLBACK`, `COMMIT` and errors;
  - roles: `SET [LOCAL] ROLE` and `SET SESSION AUTHORIZATION` by a superuser and an ordinary
    role, refusals, unknown roles, `RESET`, `current_user` and `session_user`;
  - cursors: `DECLARE` (binary, `SCROLL`, `NO SCROLL`, `WITH HOLD`), every `FETCH` / `MOVE`
    direction, zero counts, `CLOSE`, the errors, and over the extended protocol;
  - extended protocol and limits, among them a message declaring 10 001 bytes after login for
    each of the 13 frontend types (Q P B F d wait for the body, the others close);
  - what tools and intruders send after logging in: psql's `\d` family, `pg_dump`,
    `pg_dumpall`, sqlmap `--direct`, the statements of the Metasploit PostgreSQL modules,
    reconnaissance, `COPY … FROM PROGRAM`, large objects, server files, C and PL functions,
    `DO`, role, database and server changes;
  - `SET` values of every type and their canonical `SHOW` forms, transaction characteristics
    and read-only refusals, lexical errors, `pg_cursors` and `WHERE CURRENT OF`, the
    replication commands (with a `pg_hba.conf` line added), also with `database=replication`
    as `pg_receivewal` and `pg_basebackup` send it;
  - server files as a superuser reads them, unterminated and truncated statements, refusals
    over the extended protocol, cursors without `SCROLL`, the limits and keyword checks of
    parameters and what `SET` takes as an unquoted value;
  - what a superuser and an ordinary role each get for the statements of the other sessions;
  - leftover words after `SHOW`, `RESET` and `FETCH`, `E'…'` escapes, positioned statements on
    what does not exist, long setting values, the forms of numbers, and the splitting of the
    startup `options`.
- **Connection limits** (`connection-limits.yaml`): with 100 and with 97 connections held, the
  refusals before and after authentication.
- **193 binary values** (`binary-types.json`), among them the geometric, network, `money`,
  bit-string, range, multirange, text search, snapshot and object identifier types and their
  arrays: converted to the bytes the reference sent, and received as such by `tokio-postgres`
  for the types it knows.
- **Refusals captured with a small client**, not in `scenarios.yaml` because the reference
  needs a `pg_hba.conf` line for them: replication (extended query, function call),
  GSSAPI failures, SASLprep, cancel. `tests/session_features.rs` checks the engine against
  the recorded texts.
- **Live re-capture** on 2026-12-23 on a fresh x86_64 install: the 206 conversations of
  `scenarios.yaml` not tagged `tools`, run in file order, give 202 identical transcripts; the
  other 4 contain `version()`, which names the CPU architecture (captured on arm64). The 19
  `tools` sessions, run alone on a fresh install, differ only in the salted SCRAM verifiers of
  `pg_authid`. The replication conversations are identical. In the same run psql 18.7 as each
  role differed from the engine only by that architecture, and nmap `-sV` not at all.
- **Golden Lab corpus gate** (`lab/corpus/postgres`, 60 probes, 5 + 3 repetitions on two
  installs). Candidate: `examples/lab_candidate.rs` built for `aarch64-unknown-linux-musl`, run
  in a container on an internal network behind the lab's socat gateway image, so both sides
  cross the same hops. `rsh-lab score` with byte and tool parity thresholds of 100 %: **FAIL,
  94.0**.
  - bytes 58/60: the two failing probes (`sasl-first`, `sasl-wrong-proof`) differ only in the
    random SCRAM server nonce and salt. The differ splits that base64 into segments by
    alignment, so a `/` or `+` the reference sample lacked counts as a difference. The engine's
    values have the reference's shape (18 random bytes after the client nonce, 16-byte salt).
    The lab is asked to treat them as whole tokens.
  - timing 9/15 route classes pass the KS test. In five that fail (`login`, `version`,
    `query-before-auth`, `ssl-then-startup`, `gssenc-request`, medians 2.9–4.2 ms against
    1.1–2.3 ms), PostgreSQL is slower when it answers the first message after the corpus's
    idle second. In the sixth (`nmap-kerberos`, inside the back-to-back nmap burst) the engine
    is slower: 1.6 ms against 1.1 ms (`PROVENANCE.md`, "Timing"). The engine has no model for
    idle-dependent latency.
  - the 60 s silent close of a connection idle before or during the startup packet
    (`idle-no-startup`, `idle-after-startup`) is byte-identical; it is the persona's
    `timeouts.authentication`.
  - tools 3/3.
  Measured on 2026-12-22 on the code before the merge of 2026-12-22 (cursors, roles, settings);
  not re-run since.

Reproduce: `cargo test`. With the reference up (`lab/up.sh postgres-18.7`) and the lab binary
built (`RSH_LAB_BIN`): `RSH_PG_LIVE=1 cargo test --test captured_postgres_18_7 live`.

**Statement families** (`generalise.yaml`, 67 patterns): role, database, privilege, extension,
function, `DO`, `ALTER SYSTEM`, refused server file calls, large object and `pg_sleep`
statements with other names get the answer captured for one of them. The answers are captured;
which statements form a family is a judgement. A family answers a superuser and another role
as each was answered. What a family cannot know: whether an object the
statement names exists (`DROP ROLE nosuchrole` of another name succeeds, `ALTER SYSTEM SET`
accepts any parameter name), `IF NOT EXISTS` notices, what a `DO` block or function body does
(no notice or error from inside it), the lower-casing of an unquoted name in an error text, and
time (`pg_sleep` answers at once). A family also reports success for statements that every
server refuses whatever it holds (`ALTER USER postgres WITH NOSUPERUSER`,
`DROP ROLE pg_monitor`, `CREATE ROLE pg_x`, `CREATE USER x PASSWORD` with no value).

**How statements are answered** with this persona:

| | Statements | Source |
|---|---|---|
| Exact, recorded | `SELECT version()`, `current_user`, `current_database()`, `user, session_user`, `SELECT datname FROM pg_database`, `SELECT 1`, `SHOW ALL`, the psql, `pg_dump` and sqlmap catalogue queries, the statements of the sessions above | `exchanges.yaml`; where superusers and other roles were answered differently, on whether the current role is a superuser (`is_superuser`) |
| Family (heuristic) | The statement families above | `generalise.yaml` through `exchanges.yaml` |
| Recorded files | `pg_read_file`, `pg_read_binary_file`, `pg_ls_dir`, `lo_import` by a superuser, for the paths the recordings decide | `exchanges.yaml` `server_files` |
| Modelled, engine and persona (differences under Known gaps) | `SET` / `RESET` / `SHOW` of the settings, role switches, cursors, transaction verbs and options, read-only and in-block refusals, lexical errors, failed-transaction errors, extended-protocol errors, COPY FROM STDIN, connection limits, protocol errors | `persona.yaml`, `exchanges.yaml` `session` |
| Heuristic | Any other statement: `ERROR 42601 syntax error at or near "<first word>"` (the reference's answer to `SELEC 1`), or at end of input for one that stops short; the classifier (`heuristics/postgres.yaml`) | `persona.yaml` `miss`; wrong for valid SQL |
| Not covered (twin) | Every other valid SQL, tables the client creates, large-object state | reported as `miss` events |

**Still assumed** (listed with reasons in `PROVENANCE.md`): `no_hba_entry` and the TLS
mechanisms (unreachable on the reference), the pid range, the miss heuristic, details of
SCRAM malformations other than the channel-binding flag, role memberships beyond the two lab
accounts and `pg_monitor`, the engine's 1 MiB buffer. Everything the `oauth` method sends is
the operator's: the 18.7 image has no token validator, so nothing was captured.

### Other fixtures

`tests/fixtures/illustrative-*` (marked UNVERIFIED) are invented, for engine tests only.
Behaviours chosen without a reference for other personas: early-data check only after
answering `S`; SET values without `check` or `keywords` are stored verbatim; an error-only recorded
result is sent at Parse.

## Known gaps

- A client that left: only the byte budget and a zero time budget are tested, not the passing
  of the deadline during a drain, nor what is recorded behind a session the server ends. A
  client that stays but never reads may see the connection close up to `close_grace_ms` later.
- Input that the network had not delivered when a connection was reset is lost.
- Statements past `limits.max_statements` in one query are only counted.
- A `Query` of several statements is answered statement by statement. PostgreSQL parses the
  whole string first, so a syntax error in a later statement stops the earlier ones there but
  not here.
- A cancelled simple query gets the error alone; PostgreSQL may have sent the
  `RowDescription` first. Cancel is acted on only while a statement waits on pacing or the
  responder, and only when the persona defines `query_canceled`.
- Savepoints and two-phase commit: `SAVEPOINT`, `RELEASE`, `ROLLBACK TO`, `PREPARE
  TRANSACTION` and `COMMIT`/`ROLLBACK PREPARED` are misses; without a twin the error fails the
  block (inside a block, the two `PREPARED` commands get the reference's refusal).
- `SET`: values of settings without a `check` or `keywords` are stored as sent, and
  `SET client_encoding` does not convert the text the engine sends. `client_min_messages` below
  `warning` sends no debug messages. `lc_*` take a locale name with non-ASCII characters, which
  the reference refuses with a warning.
- A read-only transaction does not refuse a `DO` block that writes. It refuses a writing
  statement before the names in it are looked at: `SELECT nextval('x')`, `setval` or
  `INSERT INTO nosuch` on a relation that does not exist get `25006`, the reference `42P01`
  (the engine does not know which relations exist).
- A statement in a multi-statement `Query` that stops short is found only if it is the one
  missed, and only the unfinished forms listed in `scan.rs` are known.
- SQL-level `PREPARE` / `EXECUTE` are not modelled: an `EXECUTE` that was recorded answers as
  recorded without any `PREPARE`, others are misses.
- Nothing is created or dropped: a table, role or large object the client creates does not
  appear, and a recorded answer does not change when the object is dropped (`DROP TABLE IF
  EXISTS shipments` as a superuser answers as recorded after a drop).
- A `SELECT` of a literal (an `E'…'` string among them) is a miss unless recorded.
- Cursors: rows are materialised from the declared query's answer (bounded by the responder's
  rows); `pg_cursors` lists them in declaration order; `WHERE CURRENT OF` knows plain
  single-table scans, and which sorts an index serves from the persona (a reference that has
  analysed the table may plan a sort instead, and refuse). A deleted row is remembered by the
  values the cursor read, so a cursor with other columns does not see it as the same row.
  Whether a cursor without `SCROLL` can go back is judged from the words of its query and the
  names in `forward_only_views`, not a plan. That list was read with `SELECT *`: a cursor over
  named columns of `pg_roles`, `pg_user`, `pg_shadow` or `pg_available_extensions` cannot go
  back here, though it can on the reference for some column lists.
- Positioned statements the server refuses are answered `UPDATE 1`: another schema, a column
  list with an unknown column, an unknown or system column in the expression, a missing or
  incomplete assignment.
- Answers are recorded for the databases `northwind` and `postgres`. In `template1`, which
  accepts logins, `SELECT current_database()` and the first statements of `psql` (`\d`, `\dt`,
  `\l+` and the like) get a syntax error no server would send; in `postgres`, statements on
  `northwind`'s table `shipments` are answered although the table is not there.
- Startup `options` that are no valid argument (`work_mem=1`, `-c work_mem`, a bare `-c`,
  a name `a..b`) are ignored and the login succeeds. An unsupported `client_encoding` is
  refused with severity `ERROR` instead of `FATAL`, and an unknown `temp_tablespaces` at
  startup is refused although the server accepts the login. After
  `-c session_authorization=<role>` the engine reports that role, the server the logged-in one;
  an unclosed quote in `DateStyle` gets another `DETAIL`.
- Some refused Unicode escapes get another text, code or position than the server's, and
  escapes in the continuation of an `E'…'` string or before its missing quote are not checked.
- Smaller differences in `SHOW`, `RESET`, `FETCH` and `SET`: `SHOW ;` errs at end of input, not
  at `;`; `RESET "all"` resets everything and `SHOW "all"` is not answered as `SHOW ALL`;
  `SET LOCAL` with a list outside a block sends no warning first; `SET search_path TO on, off`
  and `DEFAULT, 1` are reported differently; `FETCH select` and `FETCH FROM table` are
  answered as unknown cursors, not as syntax errors. After `COMMIT AND CHAIN`, an error and another
  `COMMIT AND CHAIN`, the server keeps `serializable` and the engine does not.
- Server files: what was recorded at capture (`postmaster.pid` keeps that run's process id and
  start time). `lo_import` stores nothing, and without an object identifier answers the
  captured one each time.
- Connection limits count one persona object: decoys that share it share the slots, and
  `reserved_connections` above 0 is not modelled.
- Catalog answers are those of the captured database: `pg_dumpall` of the other databases gets
  `northwind`'s, and `pg_authid`'s verifiers do not have the salts the persona logs in with.
  Sizes and other values that change over a server's life are those of the capture.
- GSS encryption after `G` (no acceptor: the first token is captured, the connection closed);
  Kerberos tokens are captured, not answered (no acceptor in `rsh-base`).
- OAUTHBEARER: no captured persona.
- Replication: no WAL, `START_REPLICATION` and `BASE_BACKUP` stream nothing; the recorded
  commands answer as on the reference, others are misses. So `pg_receivewal` and
  `pg_basebackup` get as far as `IDENTIFY_SYSTEM` and then an error no server would send
  (`cannot execute SQL commands in WAL sender for physical replication`), including for
  `CREATE_REPLICATION_SLOT` with a name other than the recorded ones.
- Binary conversion: `money` in the en_US format only; object identifier types (`regclass`, …)
  only from a number or `-` (a name needs the catalog: record `binary_hex`); no composite or
  anonymous record types.

## Tests

`cargo test` (unit, handshake, auth, query, tls, limits, descriptors, robustness proptests,
session features, binary formats, PostgreSQL 18.7 regression, tokio-postgres interop, psql
interop — the last skipped without Docker or the image; override with `RSH_PG_PSQL_IMAGE`).
`RSH_PG_LIVE=1` adds the live re-capture (skipped without Docker, the reference or the
`rsh-lab` binary, `RSH_LAB_BIN`): run it on a fresh reference; `RSH_PG_LIVE_TOOLS=1` compares the
`tools` sessions instead of the others, on another fresh one.

Lab tools (examples): `lab_probe` (`run`, `compare`, `fixture`, `timing`, `derive`: scenarios
against a server, transcript comparison, normalised fixtures, exchanges and settings from
transcripts) and `lab_candidate` (the engine on a TCP port for the lab).
