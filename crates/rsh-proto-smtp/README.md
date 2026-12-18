# rsh-proto-smtp

A data-driven SMTP server engine for RSHoney decoys. Every reply the engine sends — banner,
EHLO keyword order, codes, enhanced codes, multi-line layout, SASL prompts — and every limit,
timeout and tolerance rule comes from an `SmtpPersona`. The engine holds only the mechanism:
the command state machine, STARTTLS, SASL capture, and DATA/BDAT in bounded memory.

It **never relays or delivers**. Accepted messages are streamed to a caller-supplied
`MailSink`; recipients are decided by a caller-supplied `RecipientPolicy`; credentials by
`rsh_base::AuthPolicy`. Everything observable is reported as typed, serde-serialisable events.

## Public API

```rust
pub async fn serve_connection(
    io: impl rsh_base::Io,              // already TLS on implicit-TLS ports (set conn.tls)
    conn: rsh_base::ConnInfo,
    persona: Arc<SmtpPersona>,
    handler: Arc<dyn SmtpHandler>,
    env: Arc<dyn rsh_base::Env>,
) -> Result<SmtpSummary, SmtpError>;   // Err only for an invalid persona; I/O ends the session

pub trait SmtpHandler: Send + Sync + 'static {
    fn on_event(&self, conn: &ConnInfo, event: &SmtpEvent);
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader>;
    fn auth_policy(&self) -> &dyn AuthPolicy;
    fn token_exchange(&self) -> Option<&dyn TokenExchangeFactory>;   // NTLM, GSSAPI
    fn recipient_policy(&self) -> &dyn RecipientPolicy;
    fn mail_sink(&self) -> &dyn MailSink;
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;                  // level-triggered
}

pub trait RecipientPolicy {   // Accept | RejectUnknown | RejectRelay, for RCPT, VRFY, EXPN
    fn check<'a>(&'a self, q: RecipientQuery<'a>) -> BoxFuture<'a, RecipientDecision>;
}
pub trait MailSink {          // open(conn, envelope) -> MessageWriter { write(chunk), finish(outcome) }
    fn open<'a>(&'a self, conn: &'a ConnInfo, env: &'a Envelope)
        -> BoxFuture<'a, Result<Box<dyn MessageWriter>, SinkError>>;
}
```

Ready-made parts: `SmtpServices` (builder implementing `SmtpHandler`; defaults: `RejectAll`,
`PersonaRecipientPolicy`, no TLS, no token exchange), `PersonaRecipientPolicy` (accepts the
persona's domains — listed users only when a user list is given — and `postmaster`; relay
only for authenticated clients when allowed), `MemorySink`, `EventLog`, `NullObserver`.
`SERVICE = "smtp"` is the service name given to `AuthPolicy` and `TokenExchangeFactory`.

### Events (`SmtpEventKind`)

`session_start`, `client_greeting` (HELO/EHLO name and raw line), `command` (verb, raw line,
line ending, reply codes; an AUTH initial response is removed from `raw` and `redacted` is
set), `capability_used` (PIPELINING, SIZE, 8BITMIME, SMTPUTF8, CHUNKING, STARTTLS, AUTH, DSN
with the RET/ENVID/NOTIFY/ORCPT values sent, ETRN with its domain, XCLIENT/XFORWARD),
`credential` (`CapturedCredential` + PLAIN authzid + verdict; XOAUTH2 and OAUTHBEARER give
mechanism `xoauth2`/`oauthbearer`, the user and the bearer token as secret), `auth_aborted`,
`mail_from`, `rcpt_to` (with the policy verdict), `message` (envelope, size, stored bytes,
SHA-256, truncated/complete/accepted, queue id; the envelope carries per-recipient
parameters, a `dsn` request and the XCLIENT/XFORWARD attributes), `start_tls` (upgraded with
discarded/carried pipelined bytes, failed, refused), `anomaly` (early talker, pipelining
violation, bare LF line ending, bare LF/CR, NUL, over-long line, STARTTLS injection,
non-standard data terminator, 8-bit without BODY, unterminated line, interrupted data,
malformed SASL, token exchange failure, invalid HELO name, forbidden command, invalid UTF-8,
XCLIENT and XFORWARD attempts), `error_limit_reached`, `session_end` (quit, client closed,
timeout per state, session limit, input limit, error limit, policy close, TLS failure,
shutdown, I/O).

## Persona reference

See `src/persona.rs` (every field documented), the captured persona
`tests/fixtures/captured-postfix-3.10.13/persona.yaml` (with `PROVENANCE.md`) and the two
illustrative fixtures in `tests/fixtures/`. Every field added after the first release is
optional and defaults to the earlier behaviour.

| Section | What it controls |
|---|---|
| `identity.hostname`, `date_format` | `{hostname}`; `{date}` as a `time` format description and UTC offset |
| `greeting` | 220 banner, delay before it, early-talker action (`tolerate`, `discard_input`, `reject`), `early_talker_window_ms` (detection without a delay) |
| `helo`, `ehlo` | replies; EHLO first line and keyword lines in order, separately for plain, TLS, and authenticated variants. Supported extensions are derived from these lines. `helo.validation`: length, single word, charset (`any`, `hostname`, `strict_hostname`), dot required, address literals, replies |
| `syntax` | verb case, leading/trailing whitespace, `MAIL FROM: <x>`, missing brackets, CRLF-only vs LF line endings, HELO required, params only after EHLO, SMTPUTF8 for non-ASCII, NUL truncation, trailing CR stripping, tab after the verb, bare local parts, nested brackets |
| `limits` | command and SASL line lengths and the over-long action (`reply`, `truncate`, `disconnect`), message size and whether `SIZE=` is checked at MAIL, recipients, messages per connection, session input bytes and seconds, write timeout, AUTH legs, path length, echo length |
| `timeouts` | command, data, auth, TLS handshake (reply text in `replies.timeout`; absent = silent close) |
| `errors` | limit, which replies count (`negative`, `permanent`, `flagged`), `immediately` or `next_command`, soft limit and delay (errors only or every reply, per line), reset by an accepted message, junk-command limit, limit reply |
| `pipelining` | violation action; flush per reply or when pipelined input is drained; commands that end a group, exempt commands, whether unknown commands are checked, flush before a delayed reply |
| `check_order` | order of the refusal checks inside MAIL, RCPT, DATA, BDAT, AUTH, STARTTLS, ETRN, XCLIENT/XFORWARD |
| `etrn`, `xclient`, `xforward` | replies, queued domains, whether the client is authorised, accepted attributes |
| `disabled_commands` | built-in verbs answered as unknown |
| `starttls` | ready/unavailable/already-active/syntax replies; pipelined bytes `discard`, `process` (CVE-2011-0411 class), `reject` |
| `auth` | mechanism name → `plain`, `login`, `cram_md5`, `xoauth2`, `oauthbearer`, `token_exchange {mechanism}`; exact prompts; CRAM-MD5 challenge template; OAuth error challenge; final-token handling; all result replies |
| `mail`, `rcpt`, `data` | every outcome reply; address-syntax and parameter replies (per keyword, missing value, SIZE overflow), parameters accepted without their extension, duplicates, DSN value checks; `rcpt.reject_unknown` (enumeration); queue-id template; end-of-data sequences; bare LF in data; oversize action; BDAT replies, chunk limit, failed-transfer state, size counting |
| `recipients` | domains, users, authenticated relay, address extension delimiter, bare local parts, `%`/`!`/`@` routing as relay, quoted local parts (used by the default policy) |
| `vrfy`, `expn` | `static` reply or `lookup` through the recipient policy, reply for a missing argument |
| `replies` | unknown command, empty line, invalid UTF-8, forbidden commands (verbs, header-like lines, non-letter start), syntax, bad sequence, need HELO, NOOP, RSET, HELP, QUIT, timeout, shutdown |
| `custom_commands` | extra verbs with fixed replies; they override built-ins (`GET` → close, disable `VRFY`) |

Every `Reply` has `code`, optional `enhanced`, `text` (string or list for multi-line),
`enhanced_on` (`every_line`, `first_line`, `last_line`), `raw` (exact bytes, escape hatch),
`delay_ms` (tarpits, failed-login slowness), `close`, and `error` (override of the counting
rule). Templates are checked at load time; placeholders are listed in `src/template.rs`.
Values from the network (`{helo}`, `{sender}`, `{recipient}`, `{command}`) are stripped of
control characters and capped.

## Verified, and not

- **Verified by tests (no reference system):** byte-exact conversations for two personas,
  multi-line layout and EHLO order, STARTTLS with a pass-through upgrader including the
  pipelined-injection case in its three modes, PLAIN / LOGIN / CRAM-MD5 (RFC 2195 vector) and
  a token exchange with accept and reject, dot-unstuffing (property round trip), size limits,
  bare LF, smuggling terminators, BDAT, error limits, timeouts and session limits under
  paused time, interoperability with the `lettre` client over TCP, and property tests on
  arbitrary bytes and command sequences (no panic, bounded buffer, connection always ends).
- **Captured from a real system:** `tests/fixtures/captured-postfix-3.10.13/` holds 194
  scenarios, the transcripts Postfix 3.10.13 gave for them in the Golden Lab, and the persona
  written from those transcripts (`PROVENANCE.md` lists the evidence for each value and the
  values the reference could not reach). `examples/lab_candidate.rs` serves the engine with it
  (`--check` loads and validates it); the engine's transcripts have not yet been compared with
  the reference's in this revision.
- **Not verified against a real system:** the illustrative fixtures
  (`illustrative-exchange-like.yaml`, `illustrative-postfix-like.yaml`) are written from
  memory and marked `UNVERIFIED`. Nothing is captured for Exchange or for a Postfix with SASL.

## Known gaps

- Engine-versus-reference parity for the captured Postfix persona is not yet run (serve with
  `lab_candidate`, capture with `lab_scenarios`, compare); no automated parity test.
- Timeouts and delays use the tokio timer; `rsh_base::Env` provides clocks but no sleep. Tests
  use paused tokio time. Event timestamps and dates do use `Env`.
- Early talkers without a greeting delay are detected within `early_talker_window_ms`, an
  approximation of an instant pending-input check.
- No TURN/ATRN semantics (use `custom_commands` for fixed replies); ETRN never starts a queue
  run; accepted XCLIENT/XFORWARD attributes are recorded, not applied to policy decisions.
- No tests yet for the features of this revision (check order, junk limit, DSN, OAuth, ETRN,
  XCLIENT/XFORWARD, HELO validation, BDAT failed state, forbidden commands).
- Reference behaviours not modelled: what Postfix does with command lines beyond ~4096 bytes
  (the engine truncates at `command_line_max`); the BDAT chunk threshold is only bounded;
  queue ids are random, not time-and-inode derived.
- Reply flushing is per reply or batched while input is buffered; TCP segmentation finer than
  that is not modelled.
