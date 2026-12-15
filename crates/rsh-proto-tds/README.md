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
}
TdsServices::new(Arc<ClassifierRules>)              // ready-made handler, builder style:
    .with_observer(..).with_tls(..).with_auth_policy(..).with_token_exchange(..)
    .with_responder(..).with_login_tracker(..).with_shutdown(CancellationToken)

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
   0x16 means TLS first. The stream is upgraded through `TlsUpgrader` before pre-login.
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
     - federated tokens: kept raw (security-token library inline; MSAL after `FEDAUTHINFO`).
   - The decision comes from `AuthPolicy`.
   - Version, packet size, database and lockout rules are then applied.
   - The client sees the persona failure. The event carries the true reason and `logged_state`.
5. **Session.**
   - `USE`, `SET` and transaction statements (batch or transaction-manager requests) update
     session state and are answered from the persona.
   - Every other batch or RPC call goes to the responder; unmatched requests get
     `session.miss` and a `Miss` event (raw text, normalised text, raw bytes).
   - Also handled: the reset-connection bit (with `reset_ack`), the ignore bit, attention,
     bulk-load data (a miss), and unexpected packet types (`session.unexpected`).

## Persona reference

`tests/fixtures/illustrative-alpha.yaml` and `illustrative-beta.yaml` are complete examples.
Unknown fields are rejected, and `validate()` checks consistency. Sections:

| Section | Contents |
|---|---|
| `identity` | `server_name`, `instance`, `machine_name` (template variables) |
| `framing` | initial packet size, SPID range, SPID in headers per stage (`zero`/`session`), packet ids `per_message`/`per_connection` |
| `prelogin` | `response` items `{token, value: {hex}\|encryption\|{random: {len}}, when}`, `max_options`, reactions `on_malformed`, `on_repeat`, `without_prelogin`, `legacy_login`, `unexpected` |
| `encryption` | `answers: [{client, answer, mode}]`, `otherwise`, `mask_client_cert_bit` |
| `tls` | `handshake_packet_type`, `handshake_packet_size`, `strict` (`disabled`/`accept`/`require`), `strict_violation`, `accept_raw_records` (optional, default `false`) |
| `login` | `malformed`, version rules, `login_ack`, `success` token list, databases, language, `packet_size` rule, `feature_acks`, `failures.*` `{tokens, delay, close, logged_state}`, `lockout`, `sspi`, `fedauth` |
| `session` | token lists for `use_database`, `use_unknown_database`, `set_batch`, begin/commit/rollback, `tm_*`, `attention`, `reset_ack`, `miss`; reactions `malformed`, `unexpected` |
| `limits` | packet length, message bytes, messages, input bytes, RPC calls, params, value bytes, headers, features, event text |
| `timeouts` | `login_secs`, `idle_secs` (0 = none), `session_secs`, `write_secs`, `tls_handshake_secs` |
| `pacing` | `prelogin`, `login`, `batch`, `miss` delays `{min_ms, max_ms}` |

Token lists (`TokenSpec`), each written as a single-key map:

- `env_change`, `env_change_bytes` (`hex` | `transaction` | `empty`);
- `info` and `error` (number, state, class, message, server, procedure, line);
- `login_ack`, `feature_ext_ack`, `fed_auth_info`;
- `done`, `done_proc`, `done_in_proc`;
- `col_metadata` with `sql_type`, `row`, `return_status`;
- `raw` (hex plus typed substitutions at offsets).

Template variables in texts: `{server} {instance} {machine} {user} {principal} {database}
{old_database} {requested_database} {language} {app} {client_host} {client_ip} {client_port}
{local_ip} {local_port} {packet_size} {old_packet_size} {spid} {unix_time} {rand_hex:N}
{rand_digits:N}`. Values from the attacker are capped and stripped of control characters.

## Recorded-exchange descriptor

The format is documented in `src/responder.rs`; there is an example in
`tests/fixtures/illustrative-exchanges.yaml`. Each exchange has:

- a name;
- a `match`, either `{ batch: { exact | normalized | pattern: … } }` or
  `{ rpc: { procedure, statement: … } }`;
- a `response` token list, replayed byte-exactly with the declared substitutions.

Precedence is exact, then normalised, then pattern, then procedure-only.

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
headers, facts, answer source), `miss`, `attention`, `transaction_manager`, `anomaly`,
`session_end`.

## Evidence: verified vs assumed

**Verified:**

- **Interop with tiberius 0.13** (pure Rust):
  - pre-login;
  - TLS 1.2 inside pre-login packets, with a throw-away rcgen certificate the client verifies;
  - login-only and full encryption;
  - strict (TLS-first, ALPN `tds/8.0`) mode;
  - recorded rows over batch and `sp_executesql` RPC;
  - server errors and a failed login.
- **Byte-exact checks against an independent encoder written in the tests:** pre-login and
  login replies for two different personas.
- **Codec layouts** follow the protocol definition: LOGIN7 offsets, obfuscation, token formats.

**Assumed, not verified against a real server:**

- every value in the illustrative fixtures;
- how real products order and word their tokens;
- the TLS 1.3 tolerance (`accept_raw_records`);
- the transaction-manager request layout beyond begin, commit and rollback;
- the shape of the `FEDAUTHINFO` and federated token messages (no federated client was
  available);
- integrated authentication: tested only with a scripted token exchange, because tiberius
  integrated auth needs Windows or GSSAPI.

## Known gaps

- MARS (SMP framing) is not supported. Bulk-load data is answered as a miss and not decoded.
- `SqlType` covers common types; other types go through `raw`.
- The persona has no real-twin relay hook; a `BatchResponder` can add one.
- Federated tokens are captured as `CapturedSecret::Hash { scheme: "fedauth-…" }` until
  `rsh-base` offers a bearer-token variant.
- In-protocol TLS with TLS 1.3 needs `accept_raw_records` (observed with tiberius). Deployments
  that want strict fidelity should give the in-band path a TLS 1.2 upgrader.

## Tests

Run `cargo test` in this directory. The suites are:

- unit tests;
- `codec`: KATs, round trips, LOGIN7 fuzzed field by field;
- `handshake`: byte-exact replies, authentication, lockout;
- `session`: recorded answers, misses, builtins, facts, attention, reset, transaction manager;
- `auth`: SSPI and federated authentication;
- `limits`: paused-time timeouts, limits and pacing;
- `robustness`: end-to-end proptests;
- `tls`: strict mode;
- `interop_tiberius`;
- `classify`: the heuristics table.
