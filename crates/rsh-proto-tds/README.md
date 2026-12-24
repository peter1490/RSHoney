# rsh-proto-tds

Server-side TDS (Tabular Data Stream) engine for RSHoney decoys: it looks like a SQL server to
clients and tooling, captures every credential and request, and executes nothing.

The engine is a mechanism. Everything a client can fingerprint comes from a `TdsPersona`:

- pre-login option order and values, and the encryption answer table;
- TLS behaviour;
- `LOGINACK` and the `ENVCHANGE`/`INFO` sequence after login;
- every error number, state, class, text, server, procedure and line;
- failure delays, lockout, packet-size rules, limits, timeouts and pacing.

Answers to queries come from a `BatchResponder`, usually a `RecordedResponder` driven by an
exchange descriptor. Statements are classified as neutral facts from a shipped heuristics
table.

## Public API

```rust
pub async fn serve_connection(
    io: impl rsh_base::Io, conn: ConnInfo, persona: Arc<TdsPersona>,
    handler: Arc<dyn TdsHandler>, env: Arc<dyn Env>,
) -> Result<TdsSummary, TdsError>;              // TdsError::Persona only; I/O ends go in the summary

pub trait TdsHandler: Send + Sync + 'static {
    fn on_event(&self, conn: &ConnInfo, event: &TdsEvent);
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader>;
    fn auth_policy(&self) -> &dyn AuthPolicy;
    fn token_exchange(&self) -> Option<&dyn TokenExchangeFactory>;
    fn responder(&self) -> &dyn BatchResponder;
    fn login_tracker(&self) -> &dyn LoginTracker;     // lockout memory across connections
    fn classifier(&self) -> &ClassifierRules;
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;   // level-triggered
    fn relay(&self) -> Option<&dyn BatchRelay> { None }          // real-twin relay
    fn on_bulk_load(&self, conn: &ConnInfo, load: &BulkLoad) {}   // decoded bulk-load data
}
pub trait BatchRelay { fn relay<'a>(&'a self, req: &'a RelayRequest<'a>) -> BoxFuture<'a, RelayAnswer>; }
pub struct RelayRequest<'a> { conn, session: &SessionView, packet_type, status, payload: &[u8],
                              tds_version, mars_session: Option<u16> }
pub enum RelayAnswer { Respond { tokens: Vec<u8>, rule: Option<String> }, Decline }
pub struct BulkLoad { columns: Vec<BulkColumn>, rows: Vec<Vec<Option<String>>>, row_count,
                      truncated, done, error, undecoded_len, raw_len }
TdsServices::new(Arc<ClassifierRules>)              // ready-made handler, builder style:
    .with_observer(..).with_tls(..).with_auth_policy(..).with_token_exchange(..)
    .with_responder(..).with_login_tracker(..).with_shutdown(CancellationToken)
    .with_relay(Arc<dyn BatchRelay>)                // TdsObserver::on_bulk_load gets bulk loads

pub trait BatchResponder { fn respond<'a>(&'a self, ctx: &'a RequestContext<'a>) -> BoxFuture<'a, Answer>; }
RecordedResponder::from_yaml(&str) / ::new(ExchangeDescriptor)
TdsPersona::from_yaml(&str) / .validate()
ClassifierRules::shipped() / ::from_yaml(&str)
pub const SERVICE: &str = "tds";
```

The engine never binds, listens, connects, opens files or runs anything. It reads time and
randomness only from `Env`.

The `codec` module is public for tools and tests:

- packet framing and reassembly;
- pre-login;
- LOGIN7, with a builder;
- the token stream writer and decoder;
- SQL batch, RPC, transaction manager and federated-token messages.

## Connection flow

1. **Optional strict mode.** With `tls.strict` set to `accept` or `require`, a first byte of
   0x16 means TLS first. The stream is upgraded before pre-login, through the handler's
   `strict_tls_upgrader()`.
2. **Pre-login.** The client's options are kept raw, with irregularities reported. The answer
   is built from `prelogin.response`, in that order; `when: client_sent` options appear only if
   the client sent them. The encryption byte comes from `encryption.answers`.
3. **In-protocol TLS** (`mode: login_only | full`):
   - the handshake travels inside packets of type `tls.handshake_packet_type`, through an
     adapter over the framing and `TlsUpgrader`;
   - `login_only` returns to clear text right after LOGIN7;
   - `full` stays encrypted.
4. **LOGIN7.**
   - Every offset and length is validated, and the password is de-obfuscated.
   - Each credential is captured:
     - SQL logins: `sql-login`, plus `sql-login-new-password` on a password change, both as
       `CapturedSecret::Plaintext`;
     - integrated logins: through `TokenExchangeFactory` over several legs (NTLMSSP gives
       `Mechanism::Ntlm`, 0x60/0xA0/0xA1 gives `Spnego`);
     - federated tokens: kept raw (security-token library inline; MSAL after `FEDAUTHINFO`) as
       `CapturedSecret::Hash { scheme: "fedauth-…", value: token }`; a JWT's unverified
       claims name the account (`upn`, `unique_name`, `preferred_username`, `email`, `appid`,
       `oid`, `sub`) and the tenant (`tid`, as `domain`).
   - The decision comes from `AuthPolicy`.
   - Version, packet size, database and lockout rules are then applied.
   - The client sees the persona failure. The event carries the true reason and `logged_state`.
5. **Session.**
   - `USE`, `SET` and transaction statements (batch or transaction-manager requests) update
     session state and are answered from the persona.
   - Every other batch or RPC call goes to the responder; unmatched requests get
     `session.miss` and a `Miss` event (raw text, normalised text, raw bytes).
   - With `relay: on_miss | first`, batches and RPC messages go to the handler's
     `BatchRelay` (raw message in, raw tokens out, answer source `real`); a declined relay
     falls back to the responder or the miss.
   - Bulk-load data is decoded (`COLMETADATA`, `ROW`/`NBCROW`, `DONE`) and handed to
     `on_bulk_load`, then answered by `bulk_load.response` (`{rows}`: rows received) or, without
     it, as a miss.
   - MARS (`mars` set, and offered in the pre-login answer): after login, a first byte 0x53
     switches the connection to SMP; to a client that was not offered it, it is a framing
     error. FreeTDS uses SMP whenever the answer says on, also when it asked for off. SYN,
     ACK, FIN and DATA are handled per session; each session reassembles its own messages;
     answers go back as DATA on the session they came from, within the client's window
     (waiting for its ACKs); the server grants `mars.window` packets and ACKs when the client
     has used them.
   - Also handled: the reset-connection bit (with `reset_ack`), the ignore bit, attention, and
     unexpected packet types (`session.unexpected`).

## A client that leaves

A failed write or a broken transport means the client is gone. What it had sent is read within
`limits.close_grace_*` and recorded: an `unanswered` event, then the `login`, `credential`,
`batch`, `rpc`, `transaction_manager` and `attention` events as usual, with the answer source
`unanswered`. No responder, relay or builtin is asked, nothing is written and no close reaction
is applied, so what follows a refused login is recorded too. A message the stream ended inside
is said in an anomaly, and a SQL batch is recorded as far as it goes (`truncated`). A login
behind in-protocol TLS cannot be read once the client is gone: the handshake needs it. The end
reason is what the client was lost to.

The same holds when the server closes on a client that is still there (a refused login, a
reaction that closes): what has already arrived behind the message it closes on is recorded in
the same way, a further login among it as a credential, and nothing is waited for. The end
reason is the close (`login_failed`, `policy_close`). What arrives afterwards is in no event.

## Persona reference

`tests/fixtures/captured-babelfish-5.4.0/persona.yaml` is a captured persona (Babelfish for
PostgreSQL 5.4.0; its `PROVENANCE.md` says where each value comes from), with its recorded
answers in `exchanges.yaml` and two TLS variants beside it. `illustrative-alpha.yaml` and
`illustrative-beta.yaml` are complete examples written from memory. Unknown fields are
rejected, and `validate()` checks consistency. Sections:

| Section | Contents |
|---|---|
| `identity` | `server_name`, `instance`, `machine_name` (template variables) |
| `framing` | initial packet size, SPID range, SPID in headers per stage (`zero`/`session`), packet ids `per_message`/`per_connection`/`constant`, `any_type_continues` (a packet of another type before the end of a message is part of it) |
| `prelogin` | `response` items `{token, value: {hex}\|encryption\|{random: {len}}\|omit, when}`, `order` (`persona`/`client`), `unlisted` (`omit`/`empty`), `max_options`, reactions `on_empty`, `on_empty_payload`, `on_unterminated`, `on_malformed`, `on_repeat`, `without_prelogin`, `legacy_login`, `unexpected`, and by packet type `before_prelogin`, `before_login` |
| `encryption` | `answers: [{client, answer, mode, reply}]`, `otherwise`, `missing`, `mask_client_cert_bit` |
| `tls` | `handshake_packet_type`, `handshake_packet_size`, `strict` (`disabled`/`accept`/`require`), `strict_violation`, `accept_raw_records` (optional, default `false`) |
| `login` | `malformed`, `malformed_short`, `malformed_empty`, `field_limit {max_chars, reaction}` (longer LOGIN7 names and passwords), `embedded_nul` (optional: the reaction to a NUL in a name or password), version rules (`min_client`, `max_client`), `login_ack`, `success` token list, databases, language, `packet_size` rule (with `multiple_of`), `feature_acks`, `failures.*` `{tokens, delay, close, logged_state}` (among them `empty_password`, `password_change`), `lockout`, `sspi` (`ignore_empty`), `fedauth`, `ignore_fedauth` |
| `session` | token lists for `use_database`, `use_unknown_database`, `set_batch`, `set_batch_more`, `set_language`, begin/commit/rollback, `commit_without_transaction`, `rollback_without_transaction`, `tm_*` (with `tm_begin_isolation`, `tm_save`, `tm_unknown`), `attention`, `reset_ack`, `miss`, `rpc_miss`, `unknown_proc_id`, `batch_odd_length`, `rpc_unknown_type`; `prepared {max_statements, unknown_handle, handle_not_int, dropped_on_reset}`, `rpc_parameter_types`, `proc_id_answers`, `transaction_ids {first, step}`, `honour_ignore_status`; reactions `malformed`, `unexpected`; and the optional blocks of the table below |
| `limits` | `max_unheard_logins` (32): login records of a connection nothing is said to any more; packet length (and `packet_len_is_packet_size`), message bytes, messages (pre-login and login ones among them), input bytes, RPC calls, params, value bytes, headers, features, event text, `close_grace_ms` (2,000) and `close_grace_bytes` (256 KiB): how long and how much is still read from a client that can no longer be answered; `max_answer_bytes` (16 MiB): once an RPC message's answer is this long its further calls are recorded, not answered (anomaly `limit_reached`) |
| `timeouts` | `login_secs`, `idle_secs` (0 = none), `session_secs`, `write_secs`, `tls_handshake_secs` |
| `pacing` | `prelogin`, `login`, `batch`, `miss` delays `{min_ms, max_ms}` |
| `mars` (optional) | `window`, `answer_fin`, `max_sessions` (16), `max_backlog` (64). Absent: no SMP |
| `bulk_load` (optional) | `response` tokens, `malformed` tokens, `max_rows` (1000) and `max_value_chars` (1024) kept for the handler. Absent: a miss |
| `relay` (optional) | `never` (default), `on_miss`, `first` |

Optional `session` blocks; absent, the behaviour before them holds (a plain answer per
statement kind, `rpc_miss` for every call that no exchange answers):

| field | what it says |
|---|---|
| `set_language_any` | every `SET LANGUAGE`, in any batch, is answered with `set_language`; the language stays |
| `set_options {known, isolation_levels, unknown, answers, switches, counts, count_max}` | the words `SET` takes; an unknown one gets `unknown`, another isolation level goes to the responder, `answers` gives single statements (by their first word) tokens of their own; an option in `switches` takes `ON` or `OFF` only, one in `counts` an unsigned number, unquoted and at most `count_max` (anything else goes to the responder) |
| `honour_nocount` | under `SET NOCOUNT ON` no `DONE` says that its row count is valid |
| `transaction_manager` | transaction-manager requests: ends without a transaction, begin-new flags (`*_and_begin`), isolation levels, savepoints (`max_savepoints`), names of an odd length, names over `max_name_bytes` (`name_too_long`, `long_name_closes`), short requests |
| `error_in_transaction {keep, silent, notice, keep_on_miss, checks_keep, keep_rules, close}` | an error ends the open transaction unless its number is in `keep`; `notice` says so unless the message holds one of `silent`; with `keep_on_miss` a statement nothing knows leaves it open; a procedure call refused before anything runs leaves it open (`checks_keep`: by the engine's own checks; `keep_rules`: by the answering rule); after an error in `close`, with a transaction open, the next request finds the connection closed |
| `batch_transaction_names {max_length, …, max_savepoints}` | `SAVE TRAN` and names after `BEGIN` and `ROLLBACK` in batches: save points, too long names, variables, names there are not |
| `rollback_consumes_savepoint` | a rollback to a save point forgets it |
| `honour_rowcount` | `SET ROWCOUNT n` limits every result to `n` rows |
| `reset_skip_transaction {tokens, close_next_in_transaction}` | the reset that keeps the transaction is refused |
| `rpc_statement {qualifiers, success, success_with_handle, statement_errors, minimum_parameters, too_few_parameters, not_text}` | `sp_executesql`, `sp_prepare`, `sp_prepexec`, `sp_execute` and `sp_unprepare` run their statement as a batch would (builtins, exchanges, miss) in the frame of a procedure; `qualifiers` name those procedures too; a failed preparation hands out no handle; a call by name without any parameter goes to the responder first and gets `too_few_parameters` if it says nothing |

A reaction is `{tokens, close, delay, then}`. In the pre-login and login stages `then` may be
`swallow` (nothing is sent any more; a login record that still arrives is recorded as a
refused credential) or `close_on_next`.

With `prepared`, `sp_prepare` and `sp_prepexec` hand out handles 1, 2, …, `sp_execute` gives
the responder the statement behind its handle, the oldest handle is dropped beyond
`max_statements`, and an unknown one gets `unknown_handle`. With `dropped_on_reset` a
connection reset forgets them and numbering starts at 1 again.

Token lists (`TokenSpec`), each written as a single-key map:

- `env_change`, `env_change_bytes` (`hex` | `transaction` | `empty`);
- `info` and `error` (number, state, class, message, server, procedure, line);
- `login_ack`, `feature_ext_ack`, `fed_auth_info`;
- `done`, `done_proc`, `done_in_proc`, `return_value`;
- `col_metadata` with `sql_type`, `row`, `return_status`. Types: `int1/2/4/8`, `bit`, `flt4`,
  `flt8`, `money`, `smallmoney`, `datetime`, `smalldatetime`, `intn`, `bitn`, `fltn`, `moneyn`,
  `datetimn`, `guid`, `decimal`/`numeric {precision, scale}`, `date`, `time`/`datetime2`/
  `datetimeoffset {scale}`, `nvarchar`, `nchar`, `varchar`, `char`, the `_max` types,
  `varbinary`, `binary`, `text`/`ntext`/`image {len}`, `xml`, `variant`, `raw`. A column of the
  three long types may name its base table, `table_name: [database, schema, table]` (templates):
  sent as counted parts from TDS 7.2, joined with `.` into one string before.
  Row text converts to each type (`12.34`, `2024-01-02 03:04:05.1234567 +01:00`, GUIDs);
- `raw` (hex plus typed substitutions at offsets);
- `when: {if, tokens}`, in a token list of the persona: the tokens only if the login named a
  language (`language_requested`), asked for another packet size than
  `{requested_packet_size_not: N}`, or negotiated TDS 7.2 or later (`tds72`, `before_tds72`).
  Not nested.

Template variables in texts: `{server} {instance} {machine} {user} {principal} {database}
{old_database} {requested_database} {language} {app} {client_host} {client_library} {client_ip} {client_port}
{local_ip} {local_port} {packet_size} {old_packet_size} {spid} {rows} {unix_time} {rand_hex:N}
{rand_digits:N} {request_first_byte} {requested_language} {requested_packet_size} {procedure}
{handle} {trancount} {request_type} {param_number} {param_name} {param_type} {match1}
{match1_lower} {user_lower} {requested_database_lower} {first_word} {last_word}
{isolation_level} {option} {isolation} {savepoint} {minimum} {signature} {name_length}`. The `_lower` forms fold ASCII
letters only. Values from the attacker are capped and stripped of control characters.

## Recorded-exchange descriptor

The format is documented in `src/responder.rs`; there is an example in
`tests/fixtures/illustrative-exchanges.yaml`. Each exchange has:

- a name;
- a `match`, either `{ batch: { exact | normalized | pattern: … } }` or
  `{ rpc: { procedure, statement: …, params: [{ name, value }] } }` (`params`: all of the
  call's parameters, in order; `~` is NULL);
- a `response` token list, replayed byte-exactly with the declared substitutions.

Precedence is exact, then normalised, then pattern, then a call with its parameters, then
procedure-only. An exchange may name a
`database` (it then applies only there, ahead of one that names none) and a `min_tds_version`
(older clients do not get it, for replayed bytes whose layout depends on the version). The
first capture group of a `pattern` is `{match1}` in the response. An exchange with
`source: miss` answers and is still counted and reported as a miss: the generic rules of the
captured descriptor do that. A quote that is never closed stays as written in the normalised
text, so it never reads like the closed one.

A column that an `AS` of a `normalized` match names takes the spelling the request gave it
(names are not case sensitive; the column shows what the client wrote). In the normalised text
a comment that is never closed leaves its `/*`. Rows that name their NULL columns in a bitmap
(`NBCROW`, in replayed bytes) are rewritten as plain rows for a client below TDS 7.3B.

A descriptor may have a `procedures` block (format in `src/procedures.rs`): what the server
says of a call that no exchange answers, by `EXEC`, by a batch that starts with a name, or by
RPC. It holds the databases and schemas, the names the server has and those it refuses, the
words that are no names, the names of the types of literals and parameters, and the responses.
A missing procedure is named with the types of its arguments; a request the block cannot read
is a miss. A system procedure asked with qualifiers it does not need is answered with what was
recorded for the bare call.

Text in `varchar`, `char` and `text` columns is encoded as Windows code page 1252.

## Classification

`descriptors/sql-heuristics.yaml` is marked `HEURISTICS` and is not verified against a
reference system. Each rule has:

- a category, one of: version, configuration, login/role/linked-server/database enumeration,
  command-execution enable, command execution, automation, file, registry, assembly loading,
  extended-procedure loading, bulk, job creation, outbound connection, impersonation,
  privilege change, account change;
- matchers: procedure, function, identifier, keyword sequence, `sp_configure` option, string
  content;
- extractions: command argument, string arguments, UNC paths, connection strings, URLs.

Command lines are extracted raw and never run. Dynamic SQL in `EXEC('…')` and `sp_executesql`
is followed to `max_depth`.

## Telemetry

`TdsEvent { seq, elapsed_ms, kind }` is serde-tagged by `type`. The kinds are:

`session_start`, `pre_login` (raw options), `encryption_negotiated`, `tls`, `login` (parsed
record and redacted raw bytes; the password is never included), `credential`, `sspi_leg`,
`fed_auth`, `login_result` (true reason and logged state), `batch`/`rpc` (text, normalised text,
headers, facts, answer source), `miss`, `attention`, `transaction_manager`, `unanswered`,
`anomaly`, `session_end`.

## Evidence: verified vs assumed

**Compared with a real server, Babelfish for PostgreSQL 5.4.0** (the captured persona; this is
evidence about Babelfish, not about Microsoft SQL Server):

- `tests/captured_babelfish.rs` replays the recorded conversations (pre-login and its
  encryption answers, TLS 1.2 handshakes, logins good and bad, session statements, catalog
  queries, RPC, attention, malformed and out-of-place messages, limits, MARS not offered,
  silences, procedure names in every form, catalog procedures by RPC, `SERVERPROPERTY`, save
  points, `SET ROWCOUNT`) and compares the replies byte for byte and whether the connection was
  closed. The conversations that differ are listed in the test, message by message, and in the
  fixture's `PROVENANCE.md`; the test fails when one of them changes or starts to match.
- `tests/conditions_replay.rs` asks the engine every recorded request again in each of the four
  databases and by TDS 7.1 to 7.3B, and holds each answer to what the reference answered under
  the same condition (`captures/conditions.json`). Left out of the comparison are dates, new
  GUIDs, object identifiers and table size estimates; of `@@SPID`, `sp_who`,
  `sys.dm_exec_sessions` and `sys.database_principals` only the columns are compared; requests
  the reference did not answer in time are not compared; at TDS 7.1 a miss is allowed.
- `tests/docker_babelfish.rs` runs FreeTDS (`tsql`, unixODBC), python-tds, impacket's
  `mssqlclient.py`, nmap (`ms-sql-*` scripts, `-sV`) and go-sqlcmd against the engine: exit
  status, output and number of connections are those against the reference, except the one
  line of the unixODBC script whose answer depends on a parameter value.

**Verified otherwise:**

- **Interop with tiberius 0.13** (pure Rust):
  - pre-login;
  - TLS 1.2 inside pre-login packets, with a throw-away rcgen certificate the client verifies;
  - login-only and full encryption;
  - strict (TLS-first, ALPN `tds/8.0`) mode;
  - recorded rows over batch and `sp_executesql` RPC;
  - server errors and a failed login;
  - a 2,000-row bulk load (`bulk_insert`), decoded and counted;
  - an Entra access token (`FEDAUTH`, security-token library), accepted and refused.
- **Interop with python-tds 1.16** (`tests/docker_clients.rs`, Docker): MARS with interleaved
  results, more than twelve SMP sessions, an answer of about thirty packets within the SMP
  window, a bulk load (`copy_to`), TLS 1.2 full and login-only with certificate and host name
  checked. pytds goes no higher than TLS 1.2.
- **Interop with FreeTDS 1.3.17 through unixODBC** (same file): `text`, `ntext` and `image`
  rows from columns with and without a table name, at TDS 7.1 and 7.4, with a further request
  after them. FreeTDS reads past the table name but the test does not compare its value; the
  value is checked against the [MS-TDS] layout in the unit tests.
- **MARS with FreeTDS**, over TLS 1.2. Offered TLS
  1.3 inside pre-login, FreeTDS sends its change-cipher-spec record and then the encrypted
  login but never its Finished, so the handshake fails whatever the server does.
- **Interop with impacket's `mssqlclient.py`** (`tests/docker_impacket.rs`): a TDS 7.1 login
  over login-only TLS, a query and a refused password. It sends no MARS option and waits for
  ever if answered one: list options a client did not send with `when: client_sent`.
- **Byte-exact checks against an independent encoder written in the tests:** pre-login and
  login replies for two different personas.
- **Codec layouts** follow the protocol definition: LOGIN7 offsets, obfuscation, token formats.

**Assumed, not verified against a real server:**

- every value in the illustrative fixtures;
- how Microsoft SQL Server orders and words its tokens: it has not been captured (its images
  ask for a licence to be accepted);
- in the captured persona: the SPID range and the engine's own bounds (listed in its
  `PROVENANCE.md`);
- the TLS 1.3 tolerance (`accept_raw_records`);
- the transaction-manager request layout beyond begin, commit and rollback;
- the shape of the `FEDAUTHINFO` and `FEDAUTH_TOKEN` messages of the MSAL workflow (tiberius
  sends the token in LOGIN7 only);
- integrated authentication: tested only with a scripted token exchange, because tiberius
  integrated auth needs Windows or GSSAPI;
- the text pointer and timestamp of a `text`/`ntext`/`image` value: 16 and 8 zero bytes, which
  clients accept; a real server's differ, and no capture supplies them yet.

## Known gaps

- A client that stays but never reads may see the connection close up to 2 s later (the
  grace runs before the close). Not compared with a capture.
- A client that leaves: input not delivered when a reset arrives is lost, and a partial RPC or
  login is only said in an anomaly (the recording has its bytes). No real server was compared:
  the grace bounds the honeypot and changes nothing a client sees.
- MARS follows [MC-SMP] and works with two open clients, but no capture of a real server's SMP
  behaviour (window value, FIN answer, ACK timing, whether SMP may start before login) exists:
  Babelfish does not offer MARS. The captured and the illustrative personas leave `mars`
  unset. SMP is recognised only after login.
- The captured Babelfish persona answers what was captured, then what its generic rules and
  its `procedures` block cover (see its `PROVENANCE.md`), and gives anything else that
  server's answer to a syntax error. Among what an attacker may try and gets that answer:
  statements of several in one batch, some functions run as procedures (`EXEC dbo.getdate`),
  the argument counts of `xp_` procedures, national literals, `SELECT` with an alias that was
  not asked, names over 63 characters, numbers beyond 32 bits, catalog relations that were not
  asked about.
- Also that miss, where the reference has words of its own: a lower-case `n'…'` literal,
  `name@…`, the schemas `public` and `pg_toast`, a name with a space, an unclosed comment,
  `SET ROWCOUNT` with a number over 2147483647 or quoted, an RPC parameter cut short (the
  reference answers 8016).
- Accepted although the reference refuses it or behaves otherwise: `SET DATEFIRST 0` or `9`,
  `SET LOCK_TIMEOUT foo`, `SET CONTEXT_INFO foo`, `SET LANGUAGE N'Deutsch'`; `SET PARSEONLY ON`
  and `SET QUOTED_IDENTIFIER OFF` change nothing; `BEGIN TRAN` takes a reserved word as a
  name; the RPC separator byte `0x80` is taken from TDS 7.2 on (the reference answers 8009).
- `EXEC ''` inside a transaction is a miss and leaves it open; the reference ends it without
  saying so.
- Transaction statements inside a batch of several are not run, so `@@TRANCOUNT` and a later
  `COMMIT` differ from the reference's. A statement nothing knows leaves a transaction open.
- Its recorded answers to statements do not depend on parameter values; `WAITFOR` and
  `pg_sleep` are not delayed; answers captured as bytes are not given to TDS 7.1 clients.
- Recorded values stay those of the capture: dates and times (`getdate`, `getutcdate` and
  `now` called by RPC answer the recorded moment, `newid` one GUID), object identifiers, the
  other sessions of `sp_who`, the times and counters of `sys.dm_exec_sessions`, and a role
  `a` in `sys.database_principals` that the capture's own sweep had made.
- Catalog answers are those of the seeded databases as recorded: statements that create or
  drop objects do not change them.
- The reference's transaction numbers advance with what is run in between; the engine counts
  transactions only. For a null handle the reference names a number left over from before.
- `SET BABELFISH_STATISTICS ON` without `PROFILE` is accepted; the reference refuses it.
- After a savepoint name of an odd number of bytes Babelfish closes that connection at a later
  request; the engine answers the error and stays.
- A large `nvarchar(max)` value is sent as one chunk; Babelfish cuts it at packet boundaries.
- Response times are not compared with the reference's.
- Bulk-load rows are reported through `on_bulk_load` (typed callback), not as a `TdsEvent`
  kind; `udt` and `xml` with a schema collection still go through `raw`; the text pointer of a
  long value cannot be declared in a descriptor.
- The relay passes whole messages: one RPC message with several calls is relayed as a unit,
  and the relay sees the engine's session view, not the twin's.
- Federated tokens are captured as `CapturedSecret::Hash { scheme: "fedauth-…" }`; the JWT
  signature is not checked.
- In-protocol TLS with TLS 1.3 needs `accept_raw_records` (observed with tiberius) and breaks
  FreeTDS. Give the in-band path a TLS 1.2 upgrader (`TdsHandler::tls_upgrader`) and strict
  mode, which wants TLS 1.3, one of its own (`strict_tls_upgrader`, by default the same).

## Tests

Run `cargo test` in this directory. The suites are:

- unit tests;
- `codec`: KATs, round trips, LOGIN7 fuzzed field by field;
- `handshake`: byte-exact replies, authentication, lockout;
- `session`: recorded answers, misses, builtins, facts, attention, reset, transaction manager;
- `auth`: SSPI and federated authentication;
- `limits`: paused-time timeouts, limits and pacing;
- `robustness`: end-to-end proptests;
- `captured_babelfish`: replay of the captured conversations, with every known difference
  listed by message;
- `conditions_replay`: every recorded request by database and protocol version, and the
  words of the sweep of relations;
- `options`: the persona and descriptor options the captures needed, one by one;
- `docker_babelfish`: the real client programs against the captured persona. Skips without
  Docker or the image `rshlab/babelfish-client:trixie-20261123`, which
  `lab/refs/babelfish-5.4.0/capture/run.sh` builds (its `go-sqlcmd` scenarios also need the
  binary that script leaves in `lab/out/cache`). It listens on the Docker bridge address, on a
  free port. Containers are named `rsh-proto-tds-babelfish-*`, run with `--rm` and 512 MB;
- `tls`: strict mode;
- `interop_tiberius`;
- `docker_clients`: pytds and FreeTDS in Docker. Skips without Docker or the image; build it
  once with `docker build -t rsh-proto-tds-clients:1 tests/docker`. Containers are named
  `rsh-proto-tds-clients-*`, run with `--rm` and 256 MB;
- `docker_impacket`: `mssqlclient.py`. Skips without Docker or the image
  `rsh-proto-ldap-impacket:1` (built from `crates/rsh-proto-ldap/tests/docker`);
- `classify`: the heuristics table.
