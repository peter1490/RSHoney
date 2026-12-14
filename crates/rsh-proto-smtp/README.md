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
set), `capability_used` (PIPELINING, SIZE, 8BITMIME, SMTPUTF8, CHUNKING, STARTTLS, AUTH, DSN),
`credential` (`CapturedCredential` + PLAIN authzid + verdict), `auth_aborted`, `mail_from`,
`rcpt_to` (with the policy verdict), `message` (envelope, size, stored bytes, SHA-256,
truncated/complete/accepted, queue id), `start_tls` (upgraded with discarded/carried
pipelined bytes, failed, refused), `anomaly` (early talker, pipelining violation, bare LF line
ending, bare LF/CR, NUL, over-long line, STARTTLS injection, non-standard data terminator,
8-bit without BODY, unterminated line, interrupted data, malformed SASL, token exchange
failure), `error_limit_reached`, `session_end` (quit, client closed, timeout per state,
session limit, input limit, error limit, policy close, TLS failure, shutdown, I/O).

## Persona reference

See `src/persona.rs` (every field documented) and the two fixtures in `tests/fixtures/`.

| Section | What it controls |
|---|---|
| `identity.hostname`, `date_format` | `{hostname}`; `{date}` as a `time` format description and UTC offset |
| `greeting` | 220 banner, delay before it, early-talker action (`tolerate`, `discard_input`, `reject`) |
| `helo`, `ehlo` | replies; EHLO first line and keyword lines in order, separately for plain, TLS, and authenticated variants. Supported extensions are derived from these lines |
| `syntax` | verb case, leading/trailing whitespace, `MAIL FROM: <x>`, missing brackets, CRLF-only vs LF line endings, HELO required, params only after EHLO, SMTPUTF8 for non-ASCII |
| `limits` | command and SASL line lengths and the over-long action (`reply`, `truncate`, `disconnect`), message size and whether `SIZE=` is checked at MAIL, recipients, messages per connection, session input bytes and seconds, write timeout, AUTH legs |
| `timeouts` | command, data, auth, TLS handshake (reply text in `replies.timeout`; absent = silent close) |
| `errors` | limit, which replies count (`negative`, `permanent`, `flagged`), `immediately` or `next_command`, soft limit and delay, limit reply |
| `pipelining` | violation action; flush per reply or when pipelined input is drained |
| `starttls` | ready/unavailable/already-active/syntax replies; pipelined bytes `discard`, `process` (CVE-2011-0411 class), `reject` |
| `auth` | mechanism name → `plain`, `login`, `cram_md5`, `token_exchange {mechanism}`; exact prompts; CRAM-MD5 challenge template; final-token handling; all result replies |
| `mail`, `rcpt`, `data` | every outcome reply; `rcpt.reject_unknown` (enumeration); queue-id template; end-of-data sequences; bare LF in data; oversize action; BDAT replies |
| `recipients` | domains, users, authenticated relay (used by the default policy) |
| `vrfy`, `expn` | `static` reply or `lookup` through the recipient policy |
| `replies` | unknown command, empty line, syntax, bad sequence, need HELO, NOOP, RSET, HELP, QUIT, timeout, shutdown |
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
- **Not verified against a real system:** both fixtures
  (`illustrative-exchange-like.yaml`, `illustrative-postfix-like.yaml`) are written from
  memory and marked `UNVERIFIED`. No product's exact texts, orderings, check order or timing
  have been captured. Real personas must be compiled from Golden Lab captures.

## Known gaps

- The order of checks inside one command (sequence before syntax before parameters) is fixed
  in code, not persona data; products may differ.
- Timeouts and delays use the tokio timer; `rsh_base::Env` provides clocks but no sleep. Tests
  use paused tokio time. Event timestamps and dates do use `Env`.
- Early-talker detection only works with `greeting.delay_ms > 0`.
- No XOAUTH2/OAUTHBEARER capture, no XCLIENT/XFORWARD, no ETRN/TURN semantics (use
  `custom_commands` for fixed replies), no DSN semantics beyond accepting the parameters.
- HELO/EHLO argument is not validated beyond being non-empty.
- Reply flushing is per reply or batched while input is buffered; TCP segmentation finer than
  that is not modelled.
