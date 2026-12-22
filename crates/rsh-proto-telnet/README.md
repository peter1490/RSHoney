# rsh-proto-telnet

A persona-driven Telnet server engine for RSHoney. The engine is a mechanism. Everything an
attacker could fingerprint comes from a `TelnetPersona` that serde can deserialise:

- the opening negotiation (order, grouping, pauses);
- the answers for each option;
- the banner and prompts, and the echo for each prompt;
- line endings, failure texts and delays;
- limits and timeouts.

The crate never binds or listens. It depends only on `rsh-base`.

## Public API

```rust
pub async fn serve_connection(
    io: impl rsh_base::Io,
    conn: rsh_base::ConnInfo,
    persona: Arc<TelnetPersona>,
    handler: Arc<dyn TelnetHandler>,
    env: Arc<dyn rsh_base::Env>,
) -> Result<TelnetSummary, TelnetError>;      // Err only for an invalid persona

pub trait TelnetHandler: Send + Sync + 'static {
    fn on_event(&self, conn: &ConnInfo, event: &TelnetEvent);
    fn auth_policy(&self) -> &dyn rsh_base::AuthPolicy;   // service name "telnet"
    fn backend(&self) -> &dyn SessionBackend;
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;       // level-triggered
    fn tls_upgrader(&self) -> Option<&dyn rsh_base::TlsUpgrader> { None }  // START_TLS
}

pub trait SessionBackend: Send + Sync + 'static {
    fn run(&self, ctx: BackendContext, io: BackendIo) -> BoxFuture<'static, BackendExit>;
}
// BackendIo { input: mpsc::Receiver<BackendInput>, output: mpsc::Sender<Bytes> }
// BackendInput: Data | Line | WindowSize | TerminalType | Interrupt | Break | EndOfFile | Eof
```

### Ready-made parts

- `TelnetServices` is a builder with `with_observer`, `with_auth_policy`, `with_backend`,
  `with_shutdown` and `with_tls_upgrader`.
- `EventLog` and `NullObserver` are observers.
- `RefusingBackend` writes a message and ends.
- `ScriptedBackend` is a test shell with a line table, an exit line, and records of every input
  and context.
- `TelnetPersona::validate()` checks a persona; `serve_connection` calls it first.
- `subneg::parse` decodes subnegotiation payloads.
- `wire::*` holds the byte constants.

### What the engine does and what the backend does

The engine keeps the following, even after login:

- RFC 1143 option processing;
- `IAC` escaping;
- conversion of bare CR and bare LF in backend output;
- in line mode, echo and line editing.

The backend only sees clean data. Input flows to the backend through a bounded channel. When
the backend lags, the engine stops reading the socket, so the back-pressure reaches the
client.

## A client that leaves

Attack tools write everything at once and close, or reset. What they sent is still recorded.

- A write that fails, a write that times out, an end of stream and a read error mean the client
  is gone. A reset does not drop what the kernel had already delivered.
- The engine then reads what was delivered, for at most `close_grace_ms` and
  `close_grace_bytes`, and records it. `close_grace_ms: 0` reads nothing more.
- Nothing is written any more. A real server's write would fail here too.
- From the first line that is recorded but not served, an `Unanswered { reason }` event marks
  the rest.
- A backend that was running is told the input has ended and has `hang_up_ms` to end (never past
  the grace), then it is dropped; its output is discarded. A backend that was not started is not
  started. What the client had sent is read and recorded meanwhile, the lines the backend was
  never given included. This is a terminal's hang-up: on a real system, `telnetd` closes the
  pseudo-terminal, the kernel sends `SIGHUP`, and the shell runs nothing more (`SIGHUP` in
  `signal(7)`; busybox `telnetd` kills the shell outright). Not captured from a reference
  server; `hang_up_ms` leaves what takes no time to finish.
- A login step still asks `AuthPolicy`, within the grace. No answer in time means refused.
- Login lines past the dialogue's end are recorded too: password lines as `Credential` events
  (refused, without asking the policy), at most `unserved_credentials_max` of them. A password
  past that number is in no event, only in the recording of the stream: a password line never
  shows it. What had been typed at a password prompt when the stream ended, without its line
  end, is a credential like a whole line.
- An end of stream also shuts the server's write half, as a real server does when it closes.
  Not after `START_TLS` was agreed.

## Persona reference

The fixtures under `tests/fixtures/illustrative-*.yaml` are complete, commented examples. Both
are invented. Top-level sections:

| Section | Contents |
|---|---|
| `identity.hostname` | `{hostname}` |
| `date_format` | `time` format v1 + `utc_offset_minutes` for `{date}` |
| `negotiation.opening` | Steps. `send: [items]` (one write), `pause_ms: N`, `await_replies: {quiet_ms, max_ms}`. Client negotiation is answered while waiting; typed data is held. |
| `negotiation.options` | Per option, by IANA name or number: `local` (our answer to `DO`), `remote` (our answer to `WILL`), each `accept`, `refuse` or `ignore`. Also `on_local_enabled` / `on_remote_enabled` items, for example `sb: {option: ttype, hex: "01"}`. |
| `negotiation.unlisted` | The policy for every other option. |
| `negotiation.ttype_requests` | Total `SB TTYPE SEND`s. The engine asks again while the name changes (RFC 1091 cycling). |
| `negotiation.subneg_iac` | `IAC x` inside a subnegotiation: `end_and_process` (default: ends it, `x` processed), `end_and_drop`, `keep` (both bytes kept, goes on to `IAC SE`). |
| `negotiation.subneg_when_disabled` | `use` (default: parsed, recorded, flagged and used) or `record_only`. |
| `negotiation.over_budget` | Beyond `negotiations_per_option`: `ignore` (default) or `refuse` (`WILL` → `DONT`, `DO` → `WONT`). |
| `negotiation.subneg_replies` | Fixed answers: `{option, prefix (hex), reply: [items], max_times}`. |
| `negotiation.charset` | `{accept: [names], max_answers}`: `CHARSET REQUEST` answered `ACCEPTED` with the first accepted name the client offers, else `REJECTED`. A client request that crosses one the server has sent is `REJECTED` (RFC 2066). |
| `negotiation.linemode` | `{mode_mask, slc: {action: ignore\|ack\|fixed, hex}, max_answers}`: answers to the client's `MODE` and `SLC`. A `MODE` with `MODE_ACK`, or equal to the mode in use, gets nothing. A mode inside `mode_mask` is agreed with `MODE_ACK` set; a wider one is answered with the common bits, without it (RFC 1184 §2.2). |
| `negotiation.start_tls` | `{require_server_follows, reset_options, after_handshake: [items], only_before_login, handshake_timeout_secs}`: the client's `SB START_TLS FOLLOWS` (after `WILL START_TLS`) starts the handshake through the handler's `TlsUpgrader`; TLS bytes sent with it are kept, also when `WILL START_TLS`, `FOLLOWS` and the ClientHello arrive in one read. |
| `negotiation.authentication` | `{reply (hex), max_answers (default 1)}`: a client's `AUTHENTICATION IS` with a token is answered `REPLY <the client's type pair> <reply>` (RFC 2941). Absent: recorded only. The `SEND` list the server offers is an `on_remote_enabled` item, for example `sb: {option: authentication, hex: "0102020f00"}`. |
| `input` | `line_endings` ⊂ {`crlf`, `cr_nul`, `lf`, `cr`} (`cr` swallows a following LF or NUL); `erase`, `erase_echo`, `kill`; `non_printable: keep\|drop`; `echo_newline`. Optional: `echo_newline_without_echo`, `kill_echo` (sent once instead of `erase_echo` per character), `high_bytes_printable` (default true), `escape_marks_binary`, `binary_line_endings` (while the client's `BINARY` is on). |
| `output` | `bare_lf: as_is\|crlf`, `bare_cr: as_is\|cr_nul` (applied to backend output only; persona texts are sent verbatim). Optional: `hold_cr_across_chunks` (default true), `binary_unconverted` (while the server's `BINARY` is on). |
| `banner` | Sent after the opening. |
| `login` | `steps` (each has `prompt`, `field: username\|password`, `echo: chars\|asterisks\|none`, optional `mechanism`, and `before_prompt` / `after_line` items such as `will: echo`). Also `success`, `failure`, `failure_delay_ms`, `max_attempts`, `at_limit`, `restart_from`, `username_from_environ`, `empty_username: reprompt\|accept`, `echo_requires_will_echo`, and `open_principal` (used when `steps` is empty). Optional: `environ_user_on_retry`, `environ_user_late` (a `USER` arriving while the first prompt waits fills it), `reprompt_after_discard` (default true). |
| `session` | `input_mode: line\|raw`, `echo`, `motd`, `exit_text`; optional `echo_requires_will_echo` (absent: the login rule) |
| `commands` | `ayt` text; `interrupt_at_login: ignore\|restart\|disconnect`; optional `break_at_login` (absent: as `interrupt_at_login`); `erase_commands` (EC and EL) |
| `limits` | `line_max`, `over_long: {action: truncate\|discard\|disconnect, text}`, `subneg_max`, `negotiations_per_option`, `negotiations_total` (every control sequence received), `max_input_bytes`, `session_secs`, `write_timeout_secs`, `backend_queue`, `backend_chunk`, `max_keystroke_gaps`, `max_line_events`, `max_anomaly_events`, `held_input_max`, `read_buffer` (default 4096), `close_grace_ms` (default 2000), `close_grace_bytes` (default 262144), `hang_up_ms` (default 100), `unserved_credentials_max` (default 64) |
| `timeouts` | `login_secs` + `login_text`, `idle_secs` + `idle_text`, `session_idle_secs` + `session_idle_text` |

`LINEMODE` `FORWARDMASK` (RFC 1184 §2.3) is persona data too: an `on_remote_enabled` item of
`linemode` whose payload is `DO FORWARDMASK` and the mask (`hex: "fd02…"`; an `IAC` in the
mask is doubled on the wire). The client's `WILL` or `WONT` is recorded.

Output items take one of these forms: `will|wont|do|dont: <option>`, which goes through the
RFC 1143 state, so a request that is already satisfied sends nothing; `sb: {option, hex}`;
`raw: {hex}`, sent verbatim, to reproduce a product that sends redundant or out-of-state
commands; and `text: <template>`.

Templates use these placeholders: `{hostname} {client_ip} {client_port} {local_ip} {local_port}
{date} {unix_time} {user} {principal} {ttype} {cols} {rows} {attempt} {rand_digits:N}
{rand_hex:N}`. Values the client controls have control bytes removed and are capped at 256
bytes.

Password steps:

- Each password step builds a `CapturedCredential` (mechanism `password` unless set) from the
  last user name entered (`None` for a password-only script) and asks `AuthPolicy`.
- With several password steps, every one must be accepted (enable-style second passwords).
- After a rejection, the engine waits `failure_delay_ms` (still answering negotiation), sends
  `failure`, and restarts at `restart_from`. After `max_attempts` rejections it sends
  `at_limit` and closes.

## Telemetry

`TelnetEvent { seq, elapsed_ms, kind }` events:

- `SessionStart` and `SessionEnd(EndReason)`;
- `Negotiation` (sent or received, with the stage);
- `Subnegotiation` with the bounded raw payload, the parsed `SubnegInfo`, the dropped count,
  `malformed` and `enabled`;
- `Command` for each in-band command;
- `Line` for each typed line:
  - raw bytes and the edited line (both empty for a redacted password line);
  - the terminator and what became of an over-long line;
  - the keystroke count, the number of arrivals, the gaps between arrivals in ms, and the
    duration;
- `Credential`, with the decision and the attempt number. A token a client sends in
  `AUTHENTICATION IS` is one too: mechanism is the authentication type (`kerberos5`, `ntlm`, …),
  the user name comes from `AUTHENTICATION NAME`, the secret is a challenge-response with the
  token as response. Nothing can verify it: the decision is always `Reject` and `AuthPolicy` is
  not asked. At most 8 per connection, kept also when the option was not agreed;
- `StartTls` (outcome, TLS parameters or error) and `SubnegAnswered` (each subnegotiation the
  engine sent in answer);
- `Login`;
- `Unanswered`: from here on the client was gone, and nothing was answered;
- `BackendExit`, with byte counts only;
- `Anomaly`. Kinds:
  - `SubnegTooLong`, `MalformedSubneg`, `UnterminatedSubneg`, `UnsolicitedSubneg`;
  - `NegotiationLoop`, `ProtocolViolation`;
  - `OverLongLine`, `BinaryInput`;
  - `EnvInjection` (an environment value starting with `-`);
  - `InputLimit`.

`TelnetSummary` carries a `ClientFingerprint` with:

- the received negotiations in order (at most 64);
- the subnegotiated options;
- terminal types (at most 8), window size, speed, X display, environment (at most 32);
- the time to the first input;
- whether data came before any negotiation.

It also carries counters and the end reason.

## Verified against a real system

- **curl 8.7.1 `telnet://`** (`tests/interop.rs`, skipped when curl or its Telnet support is
  missing). curl's own initial offers (`WILL/DO BINARY`, `WILL/DO SGA`) are answered by
  policy. curl answers `SB TTYPE SEND` and `SB NEW-ENVIRON SEND`. `USER` from `NEW-ENVIRON`
  fills the user-name step. Typed-ahead input is held through the opening. The login, the
  scripted session and the clean close all work.
- **GNU inetutils `telnet` 2.5** on a pseudo-terminal (`tests/inetutils.rs`, skipped without
  it or `python3`). In linemode it offers its `SLC` list, takes the acknowledgement,
  acknowledges the server's `MODE` and edits lines itself. With `-8` it negotiates `BINARY`
  and then ends lines with a bare CR, so `binary_line_endings` must include `cr` to serve it.
- **The same client refuses** `AUTHENTICATION` (`WONT`; this build has none) and
  `DO FORWARDMASK` (`SB LINEMODE WONT FORWARDMASK`).
- **The RFC texts** (`tests/options.rs`): `CHARSET`, `LINEMODE` `MODE`/`SLC`/`FORWARDMASK`,
  `BINARY`, `START_TLS` (with a real TLS handshake, rustls on both ends), `AUTHENTICATION` and
  `ENCRYPT`. No independent peer has exercised `CHARSET`, `START_TLS`, an authentication
  exchange, an accepted forward mask or `ENCRYPT`.
- **No reference server.** In particular, no fixture describes a real product. Both fixtures are
  invented (`illustrative-heron.yaml`, a Unix-like host; `illustrative-wren.yaml`, a switch)
  and start with `# UNVERIFIED — not captured from a reference system`.

## Assumed, not verified against a reference system

Each of these is a persona option now; the default keeps the behaviour below, which no
reference system confirmed.

- **Subnegotiations.** An `IAC x` inside a subnegotiation ends it as malformed and `x` is then
  processed (`negotiation.subneg_iac`). Subnegotiations for options that are not enabled are
  parsed, recorded, flagged and used (`subneg_when_disabled`).
- **Negotiation budget.** Beyond `negotiations_per_option`, negotiation is ignored with no reply
  (`over_budget`).
- **Echo.** With `echo_requires_will_echo`, echo needs `WILL ECHO` agreed, in the session too
  (`session.echo_requires_will_echo`). The newline is echoed only when echo is not `none`
  (`input.echo_newline_without_echo`). `kill` echoes `erase_echo` once per erased character
  (`input.kill_echo`).
- **Line editing.** Bytes ≥ 0x80 are printable (`input.high_bytes_printable`); ESC is kept and
  does not mark a line as binary (`input.escape_marks_binary`); a discarded over-long login line
  re-shows the prompt (`login.reprompt_after_discard`).
- **Login.** `USER` from the environment fills step 0 on the first attempt only
  (`environ_user_on_retry`), and only if it arrived before the prompt (`environ_user_late`).
  `BRK` at login acts like `IP` (`commands.break_at_login`).
- **Output.** A CR at the end of a backend chunk is held until the next byte
  (`output.hold_cr_across_chunks`).
- **Implemented from the RFCs, not checked against a reference server:** `CHARSET` answers,
  `LINEMODE` `MODE`/`SLC` answers, `START_TLS` (draft-altman-telnet-starttls: the client's
  `FOLLOWS` starts TLS), `BINARY` line endings and unconverted output.

## Known gaps

- **Bounds.** `unserved_credentials_max` and the held lines have no crate test of their own. A client that stays but
  never reads may see the connection close up to `close_grace_ms` later.
- **Synch.** TCP urgent data is not visible through `Io`. `IAC DM` is recorded, but the data
  before it is not discarded.
- **LINEMODE.** The engine keeps editing lines itself whatever mode or forward mask the client
  acknowledges.
- **AUTHENTICATION.** Tokens are recorded, never verified: no Kerberos, SRP or other exchange
  is carried out, and one fixed `REPLY` is all a client gets.
- **ENCRYPT.** Messages are recorded (`SubnegInfo::Encryption`). There is no key exchange and
  no stream encryption; fixed answers go through `subneg_replies`.
- **No in-session "enable" interception.** A second password after login belongs to the
  backend.
- **Timers use tokio time.** `rsh_base::Env` has no timer, so pauses, delays and timeouts use
  `tokio::time`, while timestamps and keystroke gaps use `Env::monotonic`.
- **A client that leaves.** Input not yet delivered when a reset arrives is lost: the client's
  kernel never sends it. `held_input_max` still bounds what is kept while the opening or a
  failure delay runs. A backend that needs longer than the grace for the delivered lines loses
  the report of the ones it had not reached. That the grace values match a real server is not
  verified: they bound the honeypot, they change nothing a client sees.
- **Back-pressure granularity.** One read (`limits.read_buffer`) can queue a little more than
  `backend_queue` items before back-pressure applies.
