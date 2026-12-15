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
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader>;
    fn auth_policy(&self) -> &dyn AuthPolicy;
    fn responder(&self) -> &dyn QueryResponder;
    fn classifier(&self) -> &Classifier;
    fn upload_sink(&self) -> &dyn UploadSink;
    fn admit(&self, conn: &ConnInfo) -> Admission { Admission::Accept }
    fn backend_pid(&self, conn: &ConnInfo) -> Option<u32> { None }
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;
}
pub struct PgServices;                        // ready-made handler, builder methods with_*()

pub trait QueryResponder: Send + Sync {
    fn respond<'a>(&'a self, req: &'a QueryRequest<'a>) -> BoxFuture<'a, Answer>;
    fn function_call<'a>(&'a self, req: &'a FunctionRequest<'a>) -> BoxFuture<'a, FunctionAnswer>;
}
pub struct RecordedResponder;                 // new(Exchanges) / from_yaml(&str) -> Result<_, DescriptorError>
pub struct FallbackResponder; pub struct MissResponder;

pub trait UploadSink { fn open(..) -> BoxFuture<Result<Box<dyn UploadWriter>, SinkError>>; }
pub struct MemoryUploadSink; pub struct NullUploadSink;
pub fn default_classifier() -> Arc<Classifier>;  // heuristics/postgres.yaml
```

Events (`PgEvent { seq, elapsed_ms, kind }`, serde, tagged `type`): `session_start`,
`encryption_request`, `tls_upgrade`, `cancel_request`, `client_startup` (options in order and
raw packet), `protocol_negotiated`, `auth_method`, `sasl_negotiation` (mechanism, GS2 flag,
channel-binding data), `credential` (`rsh_base::CapturedCredential` + decision + verified),
`login_complete`, `statement` (raw, normalised, classification, outcome), `miss` (raw,
normalised, literal-normalised, bound parameters, full session state), `prepared`, `bound`,
`function_call`, `setting_changed`, `upload_start`/`upload` (origin, SHA-256, size, stored,
truncated), `anomaly`, `timeout`, `session_end`.

Modules shared verbatim with `rsh-proto-mysql`: `sqltok` (tolerant tokenizer with
`Dialect::POSTGRES`/`MYSQL`, statement splitter, normaliser), `template`, `upload`,
`classify`, `matcher`.

## Persona (`PgPersona`, YAML/JSON, `deny_unknown_fields`, `validate()`)

| Section | What it controls |
|---|---|
| `facts` | Free values for templates (`{fact.version}`) |
| `protocol` | Minor versions offered, whether `NegotiateProtocolVersion` is sent, default parameter type |
| `startup` | Packet size bounds and what to do outside them, identifier truncation, special options, unknown-option error, **ParameterStatus list in order** (templated), backend key pid range and secret length |
| `tls` | SSLRequest answer, direct TLS (+ required ALPN), early data after the request (`reject` with error / `discard` / `carry`), repeated-request error |
| `auth.rules` | First match wins on connection type, databases, users → `trust`, `reject`, `password`, `md5`, `scram-sha-256`, with an optional error key |
| `auth.scram` | Iterations (≤ 100 000), salt length, **per-decoy salt seed** (stable mock salts for unknown users), nonce length, mechanisms offered without/with TLS, `tls_server_end_point` hash (hex, RFC 5929 digest of the decoy certificate), policy when the binding cannot be verified |
| `settings` | Every GUC the decoy knows: templated initial value, read-only, reported |
| `databases` | Databases that exist |
| `limits` | Message size per type class, auth message size, oversized action, startup options, fields, statements per query, tokens, prepared statements, portals, upload cap, total input, event text size |
| `timeouts` | Authentication, idle, idle-in-transaction (each with optional error), session |
| `pacing` | Delay before AuthenticationOk, after a failure, per query (range) |
| `clock` | UTC offset for `{now:…}` |
| `errors` | Every error: ordered fields (`S V C M D H P R …`, templated) or raw bytes, `fatal`. Required keys in `REQUIRED_ERRORS`; optional keys fall back as documented in `persona.rs` |

## Descriptor (`rsh-pg-exchanges/1`)

`exchanges[]`: `id`, `match` (`exact` raw text | `normalized` | `normalized_literals` |
`prefix` (normalised) | `pattern` (regex on normalised, captures `{match.N}`)), `when`
(`transaction`, `database`, `user`, `settings`, `params`), `param_types`, `results[]` (notices,
columns with table OID/column/type OID/size/modifier, rows of text / `{hex}` / `{template}` /
`{text, binary_hex}`, tag, `empty_query`, error by key or inline, effects, `copy_in`,
`copy_out`). `session` rules: SET/RESET/SHOW (column naming), transaction verbs and their tags,
notices for BEGIN-in-block and COMMIT-outside. `functions[]` for fast-path calls. Substitutions:
`conn.pid`, `conn.peer_ip`, `conn.peer_port`, `session.user`, `session.database`, `setting.*`,
`fact.*`, `now:<format>`, `now_unix`, `match.N`, `param.N`, `rows`. Precedence: exact →
normalised → literals → prefix → pattern; a multi-statement query is first offered whole
(exact rules only), then statement by statement.

## Credentials

| Method | Captured as | Verified |
|---|---|---|
| `password` | `Plaintext` (or `PlaintextBytes`) | policy decides |
| `md5` | `ChallengeResponse{scheme:"postgres-md5"}`, `crackable` = `$postgres$<user>*<salt hex>*<hash hex>` (hashcat mode 11100) | against `AuthPolicy::known_password` |
| `scram-sha-256[-plus]` | `ChallengeResponse{scheme:"scram-sha-256[-plus]"}`, challenge = AuthMessage, response = ClientProof; `crackable: None` (no standard cracking format) | proof checked against `known_password`; server signature sent only on success |

Accept requires both the policy and a successful verification for challenge-response methods.

## What is verified against real software, and what is not

Verified (tests in this crate): `tokio-postgres` 0.7.19 logs in with SCRAM-SHA-256, MD5,
clear-text and SCRAM-SHA-256-PLUS over TLS (`tokio-postgres-rustls`), runs simple and prepared
queries with binary results and COPY FROM STDIN; `psql` 18 (official `postgres:18-alpine`
image, client only) does the same plus `\bind` and `\copy`, with libpq's channel binding.
SCRAM against the RFC 7677 vector; MD5 against an independent computation.

**Not verified**: every persona value, error text, field order, ParameterStatus list and
catalogue answer in `tests/fixtures/` is invented (`illustrative-*`, marked UNVERIFIED). No
product profile is shipped. The heuristics table is a heuristic, not a product profile.
Behaviours chosen without a reference capture: early-data check only after answering `S`;
unknown startup options and unknown databases are reported after AuthenticationOk; SET values
are stored verbatim; `SHOW ALL` is a miss; an error-only recorded result is sent at Parse.

## Known gaps

GSSAPI/SSPI/OAUTHBEARER authentication, GSS encryption (always refused), SASLprep of
passwords, replication protocol, COPY BOTH, protocol 3.2 features (longer cancel keys),
binary COPY row counting (counts messages), cursors via `DECLARE`/`FETCH` (misses), binary
conversion for numeric/arrays/intervals (reported as an anomaly and a miss), cross-connection
cancel semantics (recorded only).

## Tests

`cargo test` (unit, handshake, auth, query, tls, limits, descriptors, robustness proptests,
tokio-postgres interop, psql interop — skipped without Docker or the image; override with
`RSH_PG_PSQL_IMAGE`).
