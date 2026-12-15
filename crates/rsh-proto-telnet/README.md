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
}

pub trait SessionBackend: Send + Sync + 'static {
    fn run(&self, ctx: BackendContext, io: BackendIo) -> BoxFuture<'static, BackendExit>;
}
// BackendIo { input: mpsc::Receiver<BackendInput>, output: mpsc::Sender<Bytes> }
// BackendInput: Data | Line | WindowSize | TerminalType | Interrupt | Break | EndOfFile | Eof
```

### Ready-made parts

- `TelnetServices` is a builder with `with_observer`, `with_auth_policy`, `with_backend` and
  `with_shutdown`.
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
| `input` | `line_endings` ⊂ {`crlf`, `cr_nul`, `lf`, `cr`} (`cr` swallows a following LF or NUL); `erase`, `erase_echo`, `kill`; `non_printable: keep\|drop`; `echo_newline`. |
| `output` | `bare_lf: as_is\|crlf`, `bare_cr: as_is\|cr_nul` (applied to backend output only; persona texts are sent verbatim). |
| `banner` | Sent after the opening. |
| `login` | `steps` (each has `prompt`, `field: username\|password`, `echo: chars\|asterisks\|none`, optional `mechanism`, and `before_prompt` / `after_line` items such as `will: echo`). Also `success`, `failure`, `failure_delay_ms`, `max_attempts`, `at_limit`, `restart_from`, `username_from_environ`, `empty_username: reprompt\|accept`, `echo_requires_will_echo`, and `open_principal` (used when `steps` is empty). |
| `session` | `input_mode: line\|raw`, `echo`, `motd`, `exit_text` |
| `commands` | `ayt` text; `interrupt_at_login: ignore\|restart\|disconnect`; `erase_commands` (EC and EL) |
| `limits` | `line_max`, `over_long: {action: truncate\|discard\|disconnect, text}`, `subneg_max`, `negotiations_per_option`, `negotiations_total` (every control sequence received), `max_input_bytes`, `session_secs`, `write_timeout_secs`, `backend_queue`, `backend_chunk`, `max_keystroke_gaps`, `max_line_events`, `max_anomaly_events`, `held_input_max` |
| `timeouts` | `login_secs` + `login_text`, `idle_secs` + `idle_text`, `session_idle_secs` + `session_idle_text` |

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
- `Credential`, with the decision and the attempt number;
- `Login`;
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
- **Nothing else.** In particular, no fixture describes a real product. Both fixtures are
  invented (`illustrative-heron.yaml`, a Unix-like host; `illustrative-wren.yaml`, a switch)
  and start with `# UNVERIFIED — not captured from a reference system`.

## Assumed, not verified against a reference system

- **Subnegotiations.**
  - An `IAC x` inside a subnegotiation ends it as malformed, and `x` is then processed (the
    way BSD-derived servers behave).
  - Subnegotiations for options that are not enabled are still parsed and recorded, and also
    flagged.
- **Negotiation budget.** Negotiation beyond `negotiations_per_option` is ignored silently, with
  no reply.
- **Echo.**
  - Echo follows the per-step mode only once `WILL ECHO` is agreed, when
    `echo_requires_will_echo` is set; that flag also applies to session echo.
  - The newline is echoed only when echo is not `none`.
  - `kill` echoes `erase_echo` once per erased character.
- **Line editing.**
  - Bytes ≥ 0x80 count as printable.
  - ESC is kept but does not mark a line as binary.
  - A discarded over-long login line re-shows the current prompt.
- **Login.**
  - The user name for `username_from_environ` is taken only for step 0 on the first attempt,
    and only if `NEW-ENVIRON` arrived before the login stage. Personas need an
    `await_replies` step for that.
  - In-band `IP` during login applies `interrupt_at_login`; `BRK` is treated the same.
- **Output.** At the end of a backend chunk, a CR is held until the next byte, to decide
  between CR LF and CR NUL.

## Known gaps

- **Synch.** TCP urgent data is not visible through `Io`. `IAC DM` is recorded, but the data
  before it is not discarded.
- **LINEMODE.** Only captured (`SubnegInfo::Linemode`). There is no MODE, SLC or FORWARDMASK
  negotiation.
- **Not implemented:** `STARTTLS` (option 46), `AUTHENTICATION`/`ENCRYPT`, `CHARSET`, and the
  `BINARY` transmission semantics. Policies can still accept or refuse these options.
- **No in-session "enable" interception.** A second password after login belongs to the
  backend.
- **Timers use tokio time.** `rsh_base::Env` has no timer, so pauses, delays and timeouts use
  `tokio::time`, while timestamps and keystroke gaps use `Env::monotonic`.
- **One read buffer.** The read buffer is 4 KiB. One read can queue a little more than
  `backend_queue` items before back-pressure applies.
