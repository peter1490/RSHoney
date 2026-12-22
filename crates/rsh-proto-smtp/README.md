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
pub struct RecipientQuery<'a> {
    pub conn: &'a ConnInfo, pub persona: &'a SmtpPersona,
    pub address: &'a str, pub sender: Option<&'a str>, pub purpose: QueryPurpose,
    pub authenticated_as: Option<&'a str>,  // AUTH, or an XCLIENT LOGIN the persona counts
    pub client_address: Option<IpAddr>,     // the peer, or an XCLIENT ADDR the persona lets act
    pub xclient: &'a [MailParam], pub xforward: &'a [MailParam],   // unverified claims
}
pub trait MailSink {          // open(conn, envelope) -> MessageWriter { write(chunk), finish(outcome) }
    fn open<'a>(&'a self, conn: &'a ConnInfo, env: &'a Envelope)
        -> BoxFuture<'a, Result<Box<dyn MessageWriter>, SinkError>>;
}
```

Ready-made parts: `SmtpServices` (builder implementing `SmtpHandler`; defaults: `RejectAll`,
`PersonaRecipientPolicy`, no TLS, no token exchange), `PersonaRecipientPolicy` (accepts the
persona's domains — listed users only when a user list is given — and `postmaster`; relay
only for authenticated clients when allowed, or for `recipients.relay_networks`),
`MemorySink`, `EventLog`, `NullObserver`.
`SERVICE = "smtp"` is the service name given to `AuthPolicy` and `TokenExchangeFactory`.

### Events (`SmtpEventKind`)

`session_start`, `client_greeting` (HELO/EHLO name and raw line), `command` (verb, raw line,
line ending, reply codes; an AUTH initial response is removed from `raw` and `redacted` is
set when a `credential` event has it, for a refused AUTH too), `capability_used` (PIPELINING, SIZE, 8BITMIME, SMTPUTF8, CHUNKING, STARTTLS, AUTH, DSN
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
| `greeting` | 220 banner, delay before it, early-talker action (`tolerate`, `discard_input`, `reject`), `early_talker_window_ms` (detection without a delay), `early_talker_pending_check` (one look for input already there, no waiting) |
| `helo`, `ehlo` | replies; EHLO first line and keyword lines in order, separately for plain, TLS, and authenticated variants. Supported extensions are derived from these lines. `helo.validation`: length, single word, charset (`any`, `hostname`, `strict_hostname`), dot required, address literals, replies |
| `syntax` | verb case, leading/trailing whitespace, `MAIL FROM: <x>`, missing brackets, CRLF-only vs LF line endings, HELO required, params only after EHLO, SMTPUTF8 for non-ASCII, NUL truncation, trailing CR stripping, tab after the verb, bare local parts, nested brackets |
| `limits` | command and SASL line lengths and the over-long action (`reply`, `truncate`, `disconnect`), optionally `command_line_split` (a longer line is taken as several lines of that many bytes, with a close after the last piece if asked), message size and whether `SIZE=` is checked at MAIL, recipients, messages per connection, session input bytes and seconds, write timeout, AUTH legs, path length, echo length |
| `timeouts` | command, data, auth, TLS handshake (reply text in `replies.timeout`; absent = silent close) |
| `errors` | limit, which replies count (`negative`, `permanent`, `flagged`), `immediately` or `next_command`, soft limit and delay (errors only or every reply, per line), reset by an accepted message, junk-command limit, limit reply |
| `pipelining` | violation action; flush per reply or when pipelined input is drained; commands that end a group, exempt commands, whether unknown commands are checked, flush before a delayed reply |
| `check_order` | order of the refusal checks inside MAIL, RCPT, DATA, BDAT, AUTH, STARTTLS, ETRN, XCLIENT/XFORWARD |
| `etrn`, `xclient`, `xforward` | replies, queued domains, whether the client is authorised, accepted attributes; per attribute the words and form a value may have (`values`: `ipv4`, `ip`, `number`, `hostname`), a value length limit, `NAME=` as not a pair. `xclient.effects`: claims act on decisions (`login_authenticates`, `authorized_networks`) |
| `disabled_commands` | built-in verbs answered as unknown |
| `starttls` | ready/unavailable/already-active/syntax replies; pipelined bytes `discard`, `process` (CVE-2011-0411 class), `reject` |
| `auth` | mechanism name → `plain`, `login`, `cram_md5`, `xoauth2`, `oauthbearer`, `token_exchange {mechanism}`; exact prompts; CRAM-MD5 challenge template; OAuth error challenge; final-token handling; all result replies |
| `mail`, `rcpt`, `data` | every outcome reply; address-syntax and parameter replies (per keyword, missing value, SIZE overflow), parameters accepted without their extension, duplicates, DSN value checks; `rcpt.reject_unknown` (enumeration); queue-id template; end-of-data sequences; bare LF in data; oversize action; BDAT replies, chunk limit, failed-transfer state, size counting. `{usec_HEX:N}` in the queue-id template gives the time part of a Postfix short id |
| `recipients` | domains, users, authenticated relay, `relay_networks`, address extension delimiter, bare local parts, `%`/`!`/`@` routing as relay, quoted local parts (used by the default policy) |
| `vrfy`, `expn` | `static` reply or `lookup` through the recipient policy, reply for a missing argument |
| `replies` | unknown command, empty line, invalid UTF-8, forbidden commands (verbs, header-like lines, non-letter start), syntax, bad sequence, need HELO, NOOP, RSET, HELP, QUIT, timeout, shutdown |
| `custom_commands` | extra verbs with fixed replies; they override built-ins (`GET` → close, disable `VRFY`) |

Every `Reply` has `code`, optional `enhanced`, `text` (string or list for multi-line),
`enhanced_on` (`every_line`, `first_line`, `last_line`), `raw` (exact bytes, escape hatch),
`delay_ms` (tarpits, failed-login slowness), `close`, and `error` (override of the counting
rule). Templates are checked at load time; placeholders are listed in `src/template.rs`.
Values from the network (`{helo}`, `{sender}`, `{recipient}`, `{command}`, `{param}`,
`{value}`) are stripped of control characters and capped.

An XCLIENT or XFORWARD claim is always recorded in the envelope and never becomes the
connection's address or an authentication in events. Only with `xclient.effects` does it change
decisions: a claimed `ADDR` stands for the client's address in `relay_networks` and in
`authorized_networks` (outside them XCLIENT is no longer announced or accepted), and a claimed
`LOGIN` counts for relaying and for `auth.required_for_mail` until the next XCLIENT. XFORWARD
never changes a decision. Templates (`{client_ip}`) keep showing the real peer.

## Verified, and not

- **Verified by tests (no reference system):** byte-exact conversations for two personas,
  multi-line layout and EHLO order, STARTTLS with a pass-through upgrader including the
  pipelined-injection case in its three modes, PLAIN / LOGIN / CRAM-MD5 (RFC 2195 vector) and
  a token exchange with accept and reject, dot-unstuffing (property round trip), size limits,
  bare LF, smuggling terminators, BDAT, error limits, timeouts and session limits under
  paused time, interoperability with the `lettre` client over TCP, and property tests on
  arbitrary bytes and command sequences (no panic, bounded buffer, connection always ends),
  including a persona with every optional rule on. `tests/options.rs` covers check order, the
  junk limit, DSN (RFC 3461 §10.1 dialogue), XOAUTH2 and OAUTHBEARER (RFC 7628 §4.1
  example), ETRN, XCLIENT/XFORWARD, HELO validation, the failed state of BDAT and forbidden
  lines. These tests use invented replies: they check the mechanism, not a product.
- **Captured from a real system:** `tests/fixtures/captured-postfix-3.10.13/` holds 194
  scenarios, the transcripts Postfix 3.10.13 gave for them in the Golden Lab, and the persona
  written from those transcripts (`PROVENANCE.md` lists the evidence for each value and the
  values the reference could not reach). `examples/lab_candidate.rs` serves the engine with it
  (`--check` loads and validates it).
- **Compared with the reference:** `tests/postfix_parity.rs` runs the 188 quick scenarios
  against the engine serving that persona and compares reply bytes, grouping and how every
  step ends (not arrival times). It always runs against the recorded transcripts (about a
  minute), and against the live reference when `lab/up.sh postfix-3.10.13` is up (about four
  and a half minutes; skips otherwise). Both passed on 2026-12-21 (Linux x86_64). Two things
  are not compared: the TLS alert rustls sends after a garbage hello (the OpenSSL reference
  closes silently), and two things that vary on the reference itself: the last line of a reply
  Postfix sends one line a second when the reading step's deadline falls between two lines,
  and, for lines of more than 8192 bytes, whether the last piece is still answered before the
  close. The six slow timeout scenarios are left to `lab_scenarios --slow` and were not run
  again.
- **XCLIENT and XFORWARD:** the captured persona's replies, value rules and effects were
  observed by hand on the lab Postfix with authorised hosts set in the running container
  (`PROVENANCE.md`, "Authorised proxy"). `tests/options.rs` asserts those replies; no test
  compares them with a live reference.
- **Not verified against a real system:** the illustrative fixtures
  (`illustrative-exchange-like.yaml`, `illustrative-postfix-like.yaml`) are written from
  memory and marked `UNVERIFIED`. Nothing is captured for Exchange or for a Postfix with SASL.

## Known gaps

- Timeouts and delays use the tokio timer; `rsh_base::Env` provides clocks but no sleep. Tests
  use paused tokio time. Event timestamps and dates do use `Env`.
- The captured persona detects early talkers with a 10 ms window, not with
  `early_talker_pending_check`: the engine looks right after `accept`, earlier than Postfix
  does, and would miss bytes the reference's check finds.
- No TURN/ATRN semantics (use `custom_commands` for fixed replies); ETRN never starts a queue
  run.
- XCLIENT: whether a claimed LOGIN changes what AUTH or EHLO answer is not known (the
  reference has no SASL); the engine leaves both alone. XFORWARD echoes a refused value with a
  space as `a?b` on the reference, `a b` here.
- Reference behaviours not modelled: the BDAT chunk threshold is only bounded; the inode part
  of a Postfix queue id is random; a rejected TLS hello is answered with an alert (rustls).
- Reply flushing is per reply or batched while input is buffered; TCP segmentation finer than
  that is not modelled.
