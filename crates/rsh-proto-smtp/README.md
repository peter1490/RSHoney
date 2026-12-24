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
    fn connection_counter(&self) -> Option<&Arc<ConnectionCounter>> { None }  // per-client limit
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
`MemorySink`, `EventLog`, `NullObserver`, `ConnectionCounter` (open connections and rate
windows per port and client address; `SmtpServices` has one, another handler returns its own to
have `limits.client_connections` and `limits.client_rates` applied. All its sessions must share
one `Env` clock).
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

### Secrets and early close

A password is in one `credential` event and in no other field of any event.
`tests/secret_table.rs` checks it for 16 ways of sending one, in 19 states, with 7 endings of
the connection, in one packet, line by line and in small pieces.

- A response the engine asked for is read as such. One that does not read (not base64,
  over-long, unfinished) is a credential with the bytes as sent (`PlaintextBytes`) and a
  verdict of `Reject`. A command sent in its place (`EHLO`, `QUIT`…) is not.
- An `AUTH` line the engine refused is a credential when it carries a secret: PLAIN, LOGIN
  (also `AUTH LOGIN <user> <password>` on one line), XOAUTH2, OAUTHBEARER, a token, `AUTH
  <response>` without a mechanism, or a mechanism unknown to SASL with a response of 8 or
  more base64 characters. `Auth me please` is not.
- After a refused `AUTH` without its secret, the lines that follow are still taken for the
  responses: a line that is not a command and is one word (any line, for a LOGIN password).
  They are answered as the persona answers any line, and their `command` event has no verb
  and no bytes. A user name that never gets its password is named in `auth_aborted`.
- Input the engine never processes (thrown away by the persona, or still buffered when the
  server closes) is read the same way. A line cut by a discard is put back together with its
  rest. There, any line that is not a command is taken for the response awaited.
- A line taken in pieces (`command_line_split`) is one credential, of at most
  `limits.max_secret_bytes` (default 64 KiB).
- An anomaly about bytes that can hold a secret carries no `raw`: its detail ends with
  `(N bytes withheld)`.
- A command line with a bare CR or LF and a secret behind it is carried up to that byte only.

The password policy is waited for `limits.auth_wait_ms` (default 30 s) at most, and never
past the session limit or a gone client's grace; without an answer the attempt is refused
and recorded.

A client that closes before reading its replies is still read. When a write fails, nothing
more is written and no delay is served; the input already sent goes through the server as
usual (commands, credentials, messages) for at most `limits.close_grace_ms` and
`limits.close_grace_bytes`. Past that, what is left is only read for secrets. The end reason
is the write error. A STARTTLS met then ends the session, since there is no handshake to do.

Gaps: a secret sent as the argument of another command (`EHLO <password>`), or in message
data, is not recognised as one. A client that pipelines a non-base64 password with spaces
after a refused `AUTH PLAIN` has it in its command line.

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
| `syntax` | verb case, leading/trailing whitespace, `MAIL FROM: <x>`, missing brackets, CRLF-only vs LF line endings, HELO required, params only after EHLO, SMTPUTF8 for non-ASCII, NUL truncation, trailing CR stripping, tab after the verb, bare local parts, nested brackets. `envelope`: `literal` (the path as sent) or `tokens` (RFC 822 tokens: comments, quoting, routes and phrases read through, parameters as words); `refuse_leading_hyphen` |
| `limits` | command and SASL line lengths and the over-long action (`reply`, `truncate`, `disconnect`), optionally `command_line_split` (a longer line is taken as several lines of that many bytes, with a close after the last piece if asked), message size and whether `SIZE=` is checked at MAIL, recipients, messages per connection, session input bytes and seconds, write timeout, AUTH legs, path length, echo length, `close_grace_ms` (default 2000, at most 60000) and `close_grace_bytes` (default 1 MiB, at most 16 MiB) for a client that no longer takes replies, `auth_wait_ms` (default 30000) for the password policy, `max_secret_bytes` (default 64 KiB) for a line in pieces, `client_connections` (open at once per address) and `client_rates` (per address and `window_secs`: `connections`, `auth`, `mail`, `recipients`, each `max` and `reply`; `new_tls_sessions` with `max`, `refused` for `STARTTLS` and `closed` for the session that exceeds it; all off when absent) |
| `timeouts` | command, data, auth, TLS handshake (reply text in `replies.timeout`; absent = silent close) |
| `errors` | limit, which replies count (`negative`, `permanent`, `flagged`), `immediately` or `next_command`, soft limit and delay (errors only or every reply, per line), reset by an accepted message, junk-command limit, limit reply |
| `pipelining` | violation action; flush per reply or when pipelined input is drained; commands that end a group, exempt commands, whether unknown commands are checked, flush before a delayed reply |
| `check_order` | order of the refusal checks inside MAIL, RCPT, DATA, BDAT, AUTH, STARTTLS, ETRN, XCLIENT/XFORWARD |
| `etrn`, `xclient`, `xforward` | replies, queued domains, whether the client is authorised, accepted attributes; per attribute the words and form a value may have (`values`: `ipv4`, `ip`, `number`, `hostname`), a value length limit, `NAME=` as not a pair. How a refused value is shown: cut at the first NUL (`values_end_at_nul`), some bytes replaced (`value_mask`, per attribute `echo_masked`). `xclient.effects`: claims act on decisions (`login_authenticates`, `authorized_networks`) |
| `disabled_commands` | built-in verbs answered as unknown |
| `starttls` | ready/unavailable/already-active/syntax replies; pipelined bytes `discard`, `process` (CVE-2011-0411 class), `reject`; `required` (commands refused before TLS, with the exempt verbs); `silent_on_non_tls` and `hello_alerts` (what follows the 220 and is no TLS hello, judged from the first record's header so that nothing is held beyond one record; `echo_record_version`; `empty_records` read past before the hello, `excess_empty_record`, `version_after_empty_record`) |
| `auth` | mechanism name → `plain`, `login`, `cram_md5`, `xoauth2`, `oauthbearer`, `token_exchange {mechanism}`; exact prompts; CRAM-MD5 challenge template; OAuth error challenge; final-token handling; all result replies; optional dialogue quirks (separate replies for a bad initial response, extra words or an over-long response, `foreign_authzid_fails`, `cram_md5_ignores_initial_response`, the two LOGIN empty-value rules, `echo_mechanism_as_sent`, `continuation_equals_is_invalid`); `failure_penalty` (waits that grow with the failures of an address, forgetting, and what the client is told when the mail server stops waiting) |
| `mail`, `rcpt`, `data` | every outcome reply; address-syntax and parameter replies (per keyword, missing value, SIZE overflow), parameters accepted without their extension, duplicates, DSN value checks and their `dsn_syntax` (`rfc3461` or `relaxed`); `rcpt.reject_unknown` (enumeration); queue-id template; end-of-data sequences; bare LF in data; oversize action; BDAT replies, chunk limit (alone or with the message so far), `BDAT 0` without LAST (`bdat_null`), failed-transfer state, size counting. `{usec_HEX:N}` in the queue-id template gives the time part of a Postfix short id, `{rand_HEX_nz:N}` a hex number without leading zero |
| `recipients` | domains, users, authenticated relay, `relay_networks`, address extension delimiter, bare local parts, `%`/`!`/`@` routing as relay (`routing_is_relay`) or followed to where it leads (`resolve_routing`), quoted local parts, `own_address_literals` (`[local IP]` and `[127.0.0.1]` are local domains, octal parts as the C library reads them), `unextended_users` (names that exist without an address extension) (used by the default policy) |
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
  lines. `tests/early_close.rs` has clients that leave at once, over a loopback socket
  (repeated), and one whose writes all fail; `tests/secrets.rs` checks that no event but a
  credential holds a password. These tests use invented replies: they check the mechanism, not
  a product.
- **Captured from a real system:** two personas, each with its transcripts and
  `PROVENANCE.md`.
  - `tests/fixtures/captured-postfix-3.10.13/`: Postfix 3.10.13 on port 25 without SASL, from
    the Golden Lab reference; 256 scenarios (250 quick, 6 slow).
  - `tests/fixtures/captured-postfix-3.10.13-submission/`: the same packages with Dovecot SASL
    and the submission service; 51 scenarios, 4 against a variant with queued ETRN domains
    and an authorised XCLIENT client, and 13 against a variant with the `anvil` rate limits set
    (`rates.yaml` holds the values read from it). AUTH PLAIN, LOGIN and CRAM-MD5 dialogues,
    failures and their delay, error limits, rate limits, TLS requirement, relaying.
  `examples/lab_candidate.rs` serves either persona (`--persona`, `--local-port 587`,
  `--account NAME:PASSWORD`; `--check` loads and validates).
- **Compared with the reference:** `tests/postfix_parity.rs` runs the quick port-25 scenarios
  against the engine and compares reply bytes, grouping and how every step ends (not arrival
  times), always against the recorded transcripts and also against the live reference when
  `lab/up.sh postfix-3.10.13` is up (skips otherwise); each takes about a minute to five.
  `tests/submission_parity.rs` does the same against the recorded submission transcripts,
  including the rate limits, and checks the delay of a failed AUTH and the connection limit
  (`tests/penalty.rs` times the growing penalty on a paused clock); its
  reference is built from
  `reference/` and nothing replays against it live. Real clients against both the reference and
  the engine gave the same results on submission: `smtplib`, `curl --ssl-reqd` with three
  mechanisms, nmap's smtp scripts (2026-12-24). The port-25 persona was also compared by hand
  on 2026-12-22 (526 address and parameter forms, 500 random command sequences, nmap). Not
  compared: the last line of a reply Postfix sends one line a second when the reading step's
  deadline falls between two lines, and, for lines of more than 8192 bytes, whether the last
  piece is still answered before the close. The slow port-25 scenarios are left to
  `lab_scenarios --slow`.
- **XCLIENT and XFORWARD:** the captured persona's replies, value rules, value echo and
  effects were observed by hand on the lab Postfix with authorised hosts set in the running
  container (`PROVENANCE.md`, "Authorised proxy"). `tests/options.rs` asserts those replies;
  XCLIENT LOGIN is also replayed from the submission set's variant transcripts.
- **Not verified against a real system:** the illustrative fixtures
  (`illustrative-exchange-like.yaml`, `illustrative-postfix-like.yaml`) are written from
  memory and marked `UNVERIFIED`. Nothing is captured for Exchange, for `smtps` (465), or for
  Cyrus SASL.

## Known gaps

- A client that leaves while part of its input is still on its way can lose that part: the
  reset that its side sends on receiving a reply discards what it had not sent yet. A real
  server loses it too.
- Input that the server itself throws away or refuses to read (after it closes) is only what
  had already been received; what is still in the socket is not read.

- Timeouts and delays use the tokio timer; `rsh_base::Env` provides clocks but no sleep. Tests
  use paused tokio time. Event timestamps and dates do use `Env`.
- Early talkers: the reference refuses input that is already there when it looks, right after
  `accept`. The captured persona waits 1 ms (the timer's step), so a client whose bytes arrive
  within that step is refused here and might be served by the reference.
- No TURN/ATRN semantics (use `custom_commands` for fixed replies); ETRN never starts a queue
  run.
- `RCPT TO:<@a:@b:@c:>` (three routes and nothing else) is accepted; Postfix calls it a bad
  address.
- A first handshake record that holds only part of the handshake header goes to the TLS
  library; the reference waits, and what the library does with it was not compared.
- After two failed logins the reference answers the third with `535` or with `454`, as its
  two 10 s timers fall; the engine always `535`.
- Control bytes in an unknown XCLIENT attribute name are removed; the reference keeps them.
- Dovecot's penalty is modelled from timed probes (`auth.failure_penalty`); how many attempts
  it remembers per address, how long it keeps a record and what concurrent attempts from one
  address do to each other are assumed. A handler without a `connection_counter` applies none.
- Rate limits: no exemption list (`smtpd_client_event_limit_exceptions`) beyond clients that may
  send XCLIENT, and resumed TLS sessions are counted as new ones (the reference does not).
  The captured personas leave the limits off, as Debian does.
- The inode part of a queue id keeps the high digits and draws the rest at random, so inodes
  are not reused as a file system reuses them.
- Address forms: only the captured ones and RFC 822 tokenising as measured are covered.
- Reply flushing is per reply or batched while input is buffered; TCP segmentation finer than
  that is not modelled.
