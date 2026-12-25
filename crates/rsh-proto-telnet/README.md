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

## Cost of hostile input

One read can hold as many line ends, signal keys or end-of-file keys as bytes. What is left of a
read behind such a stop is given back without a copy, a signal key ahead is looked for once per
read, and of the lines flushed behind a password only those that can still be reported are
kept (the others are counted), so work and memory grow with the input, not with its square.
`tests/work.rs` counts the bytes allocated for a megabyte of each. It bounds memory only: a
signal key looked for more than once per read would cost time and not fail it.

## Persona reference

Two personas are compiled from captures of real servers (`tests/fixtures/captured-*`, see
"Verified against a real system"). The fixtures under `tests/fixtures/illustrative-*.yaml` are
complete, commented examples, both invented. Top-level sections:

| Section | Contents |
|---|---|
| `identity.hostname` | `{hostname}` |
| `date_format` | `time` format v1 + `utc_offset_minutes` for `{date}` |
| `negotiation.opening` | Steps. `send: [items]` (one write), `pause_ms: N`, `await_replies: {quiet_ms, max_ms}`. Client negotiation is answered while waiting; typed data is held. |
| `negotiation.options` | Per option, by IANA name or number: `local` (our answer to `DO`), `remote` (our answer to `WILL`), each `accept`, `refuse` or `ignore`. Also `on_local_enabled` / `on_remote_enabled` items, for example `sb: {option: ttype, hex: "01"}`. |
| `negotiation.unlisted` | The policy for every other option. |
| `negotiation.ttype_requests` | Total `SB TTYPE SEND`s. The engine asks again while the name changes (RFC 1091 cycling). |
| `negotiation.subneg_iac` | `IAC x` inside a subnegotiation: `end_and_process` (default: ends it, `x` processed), `end_and_drop`, `keep` (both bytes kept, goes on to `IAC SE`). |
| `negotiation.subneg_when_disabled` | `use` (default: parsed, recorded, flagged and used) or `record_only`. An option the server asked to disable counts as enabled until the client confirms. |
| `negotiation.over_budget` | Beyond `negotiations_per_option`: `ignore` (default) or `refuse` (`WILL` → `DONT`, `DO` → `WONT`). |
| `negotiation.subneg_replies` | Fixed answers: `{option, prefix (hex), reply: [items], max_times}`. |
| `negotiation.charset` | `{accept: [names], max_answers}`: `CHARSET REQUEST` answered `ACCEPTED` with the first accepted name the client offers, else `REJECTED`. A client request that crosses one the server has sent is `REJECTED` (RFC 2066). |
| `negotiation.linemode` | `{mode_mask, slc: {action: ignore\|ack\|fixed, hex}, max_answers}`: answers to the client's `MODE` and `SLC`. A `MODE` with `MODE_ACK`, or equal to the mode in use, gets nothing. A mode inside `mode_mask` is agreed with `MODE_ACK` set; a wider one is answered with the common bits, without it (RFC 1184 §2.2). With `mode_ack_masked` the answer is always the common bits with `MODE_ACK`, as inetutils does; `mode_trailer` is sent after it. `slc_table: {max_function, defaults, initial, max_triplets}` gives the server's own special characters: what each function is set to is then kept, a setting it already has gets nothing, and requests for function 0 or a default are answered from the table. |
| `negotiation.start_tls` | `{require_server_follows, reset_options, after_handshake: [items], only_before_login, handshake_timeout_secs}`: the client's `SB START_TLS FOLLOWS` (after `WILL START_TLS`) starts the handshake through the handler's `TlsUpgrader`; TLS bytes sent with it are kept, also when `WILL START_TLS`, `FOLLOWS` and the ClientHello arrive in one read. |
| `negotiation.authentication` | `{reply (hex), max_answers (default 1)}`: a client's `AUTHENTICATION IS` with a token is answered `REPLY <the client's type pair> <reply>` (RFC 2941). Absent: recorded only. The `SEND` list the server offers is an `on_remote_enabled` item, for example `sb: {option: authentication, hex: "0102020f00"}`. |
| `input` | `line_endings` ⊂ {`crlf`, `cr_nul`, `lf`, `cr`} (`cr` swallows a following LF or NUL); `erase`, `erase_echo`, `kill`; `non_printable: keep\|drop`; `echo_newline`. Optional: `echo_newline_without_echo`, `kill_echo` (sent once instead of `erase_echo` per character), `high_bytes_printable` (default true), `escape_marks_binary`, `binary_line_endings` (while the client's `BINARY` is on). |
| `output` | `bare_lf: as_is\|crlf`, `bare_cr: as_is\|cr_nul` (applied to backend output only; persona texts are sent verbatim). Optional: `hold_cr_across_chunks` (default true), `binary_unconverted` (while the server's `BINARY` is on: no conversion, or, with `binary_raw_newlines`, no `NUL` behind a bare CR), `binary_raw_newlines` (the server's `BINARY` also stops LF becoming CR LF, in echo and in every program text) and `read_restores_modes` (a program puts that back after each line it reads). |
| `banner` | Sent after the opening. |
| `login` | `steps` (each has `prompt`, `field: username\|password`, `echo: chars\|asterisks\|none`, optional `mechanism`, and `before_prompt` / `after_line` items such as `will: echo`). Also `success`, `failure`, `failure_delay_ms`, `max_attempts`, `at_limit`, `restart_from`, `username_from_environ`, `empty_username: reprompt\|accept`, `echo_requires_will_echo`, and `open_principal` (used when `steps` is empty). Optional: `environ_user_on_retry`, `environ_user_late` (a `USER` arriving while the first prompt waits fills it), `reprompt_after_discard` (default true). |
| `session` | `input_mode: line\|raw`, `echo`, `motd`, `exit_text`; optional `echo_requires_will_echo` (absent: the login rule) |
| `commands` | `ayt` text; `interrupt_at_login: ignore\|restart\|disconnect`; optional `break_at_login` (absent: as `interrupt_at_login`); `erase_commands` (EC and EL) |
| `limits` | `line_max`, `over_long: {action: truncate\|discard\|disconnect, text}`, `subneg_max`, `negotiations_per_option`, `negotiations_total` (every control sequence received), `max_input_bytes`, `session_secs`, `write_timeout_secs`, `backend_queue`, `backend_chunk`, `max_keystroke_gaps`, `max_line_events`, `max_anomaly_events`, `held_input_max`, `read_buffer` (default 4096), `close_grace_ms` (default 2000), `close_grace_bytes` (default 262144), `hang_up_ms` (default 100), `unserved_credentials_max` (default 64), `reprint_max_bytes` (default 2 MiB of reprinted text per connection, then only the key and the newline), `output_buffer_max` (default 16384: queued output past it is written before more input is processed or read, and backend output held for a stopped terminal is bounded by it) |
| `timeouts` | `login_secs` + `login_text`, `idle_secs` + `idle_text`, `session_idle_secs` + `session_idle_text`; optional `login_ends_stopped` (the limit also ends a login whose terminal `^S` holds, as BusyBox does) |

### Fields a terminal-driver server needs

Every field below has a default that keeps the behaviour without it.

| Field | Meaning |
|---|---|
| `negotiation.opening` `await_negotiation: {answers, subnegotiations, max_ms, if_remote}` | Wait until the client has answered these options (and, for those it agreed to, sent their subnegotiation); no `max_ms`: for ever. With `if_remote`, only if the client agreed to those. |
| `negotiation.opening` `assume_remote: [options]` | Take the client's `WILL` as received where it has not answered; a `WILL` that comes later is refused. |
| `negotiation.opening` `start_login: {flush_ms, prompt_ms}` | The login program starts here: its time limit runs, what it had not been given `flush_ms` later is flushed (if negotiation was still running, nothing is lost), and the first prompt comes `prompt_ms` after. |
| option `on_remote_refused` | Sent for each `WONT` of the option (inetutils offers `SGA` and `ECHO` again after a refused `TIMING-MARK`). |
| items `when: {local, not_local, remote, not_remote, remote_unasked, not_remote_unasked, not_will_received, send}` | Send only in this option state (nesting at most 3). `remote_unasked`: the client offered the option before the server asked for it. `not_will_received`: the client has not said `WILL` for it, agreed to or not. |
| option `on_remote_enabled_unasked` | Sent instead of `on_remote_enabled` to a client that offered the option unasked (GNU `telnet` on port 23 speaks first). |
| `negotiation.answer_prefix`, `ttype_cycle.other_answer_ends` | Which payloads answer what `await_negotiation` waits for. |
| `negotiation.status.pending` | `STATUS IS` also lists what was asked and not answered. |
| item `deferred_slc` | The `SLC` acknowledgement held back by `linemode.defer_slc`. |
| `negotiation.silent` | Never answer a negotiation. |
| `negotiation.framing: {two_byte_commands, naws_payload, drop_partial_at_read_end}` | The parser of BusyBox `telnetd`: these commands are two bytes, `SB NAWS` takes exactly its payload, everything else consumes three bytes; a sequence cut by the end of a read is dropped, except a lone `IAC`. |
| `negotiation.ttype_cycle: {known, max_requests}` | Ask for terminal types until a known one or a repeat, as inetutils `telnetd` does. |
| `negotiation.status: {suffixes, omit_remote}` | Answer `SB STATUS SEND` with the options in force (but the `omit_remote` ones of the client), then these bytes. |
| `negotiation.linemode.slc: {action: ack_supported}`, `defer_slc` | Acknowledge the client's `SLC` triplets with a level, later. |
| option `local`/`remote`: `always`, `silent`; `close_on_local_enabled` | Reply each time without changing state; act without replying; `LOGOUT`. |
| `input.tty: {echo_control, word_erase, reprint, literal_next, stop, start, eof, signals, flush_mark, no_flush, echo_buffer, expand_tabs}` | A canonical terminal: `^X` echo, column-exact tab erase counted from the prompt, `^W ^R ^V ^S ^Q ^D`, signal keys that flush the line and its echo (with `flush_mark`, e.g. `IAC DM`). `echo_buffer` (default 4096, 64 to 65536): what a reprint produces in one read overwrites the oldest beyond it. `expand_tabs`: tabs become spaces in echo and session output. A kill or word erase goes through the echo buffer too: past it only the rest modulo its size is written, and the newest `echo_replay` (default 3807) operations again before the next output. `latin1_words`: bytes >= 0x80 that are Latin-1 letters belong to a word. |
| `input.strip_high_bit_unless_binary`, `cr_swallow_same_read_only`, `binary_cr_keeps_next`, `echo_beyond_limit`, `drop_trailing_nul_per_read`, `command_ends_cr_swallow` | Terminal and server details, each observed on a reference. |
| step `newline_without_echo`, `extra_newline_at`, `eof: {with_text, empty, after_hold}`, `signals: [{byte, action}]`, `prompt_before_setup` | What a prompt does with Enter without echo, a line that filled the buffer, `^D` and signal keys; whether it is written before the terminal is switched over (seen when `^S` holds it). |
| `login.c_strings` | A `NUL` ends a name or password for the policy; the events keep every byte of the line. |
| `login.before_first_prompt`, `failure_delay_spread_pct`, `final_failure`, `at_limit_delay_ms`, `max_empty_usernames`, `username_max`, `username_first_word`, `reject_username_prefix`, `discard_typeahead: {first_prompt, username, failure}` | The dialogue of `login`. Typeahead that is flushed is still recorded, passwords as refused credentials, and never used to log in. |
| `commands.ayt_raw`, `commands.as_input: [{command, input, send}]` | `IAC AYT` answered with raw bytes; in-band commands that become terminal input. |
| `commands.ayt_skips_adjacent` | An `AYT` directly behind one that was answered, in the same read, gets nothing (BusyBox). |
| `timeouts.login_from_prompt` | The login limit runs from the first prompt, without `start_login`. |
| `login.discard_typeahead.success` | Input behind the accepted password, in the same read, is recorded and neither echoed nor run. |
| `login.restores_echo`, `echo_while_unanswered` | The login program turns echo back on after a password (undoing a `DONT ECHO` that came after it started); echo does not wait for `DO ECHO`. |
| `login.linemode_keeps_echo` | After `WILL LINEMODE` a `DONT ECHO` no longer turns echo off. |
| `login.discard_typeahead.password` | What had arrived behind a password line is recorded and thrown away, without echo. |
| `login.restores_strip` | After a failed attempt the eighth bit is stripped again, although `BINARY` was turned on since the login program started, until it is turned on anew. |
| `session.typeahead_after_output_ms` | What was typed ahead is taken up, and echoed, only after the backend's first output (a shell that edits its own line), or after this long. |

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

On a terminal persona (`input.tty`) the line discipline works whether or not a program reads:

- With `discard_typeahead.failure`, what is typed during the failure delay is echoed at once,
  with the line editing and signals of the step the script restarts at, then thrown away (and
  recorded, passwords as refused credentials).
- A signal key that flushes also takes the lines ended by CR or LF before it, in the same
  read, that the login program has not read: they are recorded, never used to log in, and only
  the signal is echoed.
- `^S` holds the echo and everything the login program and the shell write until `^Q` or a
  signal key. Server answers (negotiation, `AYT`) are not held. A login program that is blocked
  writing reads nothing: typed lines wait for it, and the failure delay starts only then.
- Echo and reprint are bounded as a kernel's echo buffer is (`echo_buffer`,
  `reprint_max_bytes`, `output_buffer_max`).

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

**Two reference servers**, built in `lab/refs/inetutils-telnetd-2.6/`, recorded conversation by
conversation and replayed byte for byte by `tests/captured.rs`, with the captured client
pauses; waits of the server over 800 ms (failure delays, the 60 s login limit) must be the
server's too. Each fixture directory has a `PROVENANCE.md`.

| Persona (`tests/fixtures/`) | Server | Replayed |
|---|---|---|
| `captured-inetutils-telnetd-2.6` | GNU inetutils `telnetd` 2.6 and util-linux `login`, Debian 13 | 159 scripted conversations and 122 of 123 follow-ups; six client sessions (three of GNU `telnet`, two of them on port 23, one of THC-Hydra, two of Ncrack); 9 `nmap -sV -sC` connections |
| `captured-busybox-telnetd-1.37.0` | BusyBox 1.37.0 `telnetd` and `login` | 92 of 93 scripted conversations and 55 of 57 follow-ups; three client sessions; 3 nmap connections |

The four left out (`early-data`, `blind0`, `sig-name-susp`, `sig-name-intr`) are races of the
real server. In one conversation per server (`reprint-ring-four`) only the number of bytes is
compared. The replay also fails if the engine has sent something the server had not yet sent
when a client that waited spoke (four conversations allow it, where the real server was
late). See the `PROVENANCE.md` files.

Behaviour of these servers that is in the personas: negotiation order and what each step waits
for, which writes leave apart, terminal-type cycling, `STATUS`, `LINEMODE` `MODE`/`SLC` with
the GNU client, `BINARY`, in-band commands, options offered before they are asked for, wrong
subnegotiation answers, commands split between reads, the terminal driver's editing keys,
signals, echo, flow control, tab expansion and reprint buffer, typing during the failure delay,
flushed typeahead, login texts, delays, attempt and time limits, and how each takes a `NAWS`
that was refused.

**Attack tools**, run by hand on 2026-12-24 against the reference and against the engine with the
same persona, on a lab path without added latency (not part of `cargo test`; over a path with a
round-trip time the inetutils pair differs, see Known gaps): THC-Hydra 9.5 (`-t 1`, one right password) finds it on
both personas; Ncrack 0.7 finds the right password and reports nothing for a wrong one on both;
`nmap --script telnet-brute` finds the same account on both. Medusa 2.2 was tried against the
inetutils pair and recognised neither server.

Also checked:

- **curl 8.7.1 `telnet://`** (`tests/interop.rs`, skipped when curl or its Telnet support is
  missing).
- **GNU inetutils `telnet` 2.5** on a pseudo-terminal (`tests/inetutils.rs`, skipped without it
  or `python3`), in linemode and with `-8`.
- **The RFC texts** (`tests/options.rs`): `CHARSET`, `LINEMODE`, `BINARY`, `START_TLS` (with a
  real TLS handshake, rustls on both ends), `AUTHENTICATION` and `ENCRYPT`.

The two `illustrative-*.yaml` fixtures remain invented (`# UNVERIFIED`).

## Assumed, not verified against a reference system

What the earlier list of assumptions became:

| Assumption | Now |
|---|---|
| `IAC x` in a subnegotiation ends it and `x` is processed | Captured: inetutils answers an `AYT` inside `SB NAWS`. BusyBox takes four payload bytes, whatever they are (`framing`). Other commands inside a subnegotiation: assumed. |
| Subnegotiations for options not enabled are used | Captured: inetutils ignores a refused `NAWS` (`record_only`), BusyBox uses it (default `use`). Other options: assumed. |
| Beyond `negotiations_per_option`, no reply | Neither server has a budget (300 `DO 99` got 300 answers); the limit is the honeypot's own. |
| Echo needs `WILL ECHO` | Captured: inetutils yes, BusyBox echoes even after `DONT ECHO`. |
| Newline echoed only with echo | Captured: both write it after a password (`newline_without_echo`). |
| `kill` echoes `erase_echo` per character | Captured: both do, per column. |
| Bytes >= 0x80 are printable | Captured: inetutils clears the 8th bit unless `BINARY`, BusyBox keeps it. |
| `USER` from the environment fills the name | Captured: neither does. The behaviour of products that do stays persona data, **assumed**. |
| `BRK` at login acts like `IP` | Captured: inetutils takes it as the quit key, BusyBox ignores it. |
| CR at the end of a backend chunk held | **Assumed** (the shell is the backend's). |
| A discarded over-long login line re-shows the prompt | **Assumed**: neither server discards (both truncate). |
| `CHARSET`, `START_TLS`, forward mask, `AUTHENTICATION` and `ENCRYPT` exchanges | **Assumed** from the RFCs: neither server offers the first two; no exchange past the first reply was made. |
| Behaviour after a successful login | **Assumed**: it is the backend's. The captured shells' prompts are test data only. |

## Known gaps

- **Ncrack and Hydra over a path with latency** (inetutils persona). The real `telnetd` runs with
  Nagle on, so its banner and prompt, and the questions after its `LINEMODE` answer, leave one
  round trip after what precedes them. The engine writes them within a millisecond. With
  `TCP_NODELAY` set on the socket (`rsh-farm` sets it), at 20 to 80 ms round trip Ncrack often
  reads options, banner and prompt together, misses the prompt, sends no name and gives up, so no
  credential is recorded for that connection; Hydra finds a password that it does not find on the
  real server. A review run without `TCP_NODELAY`, at 20 ms, gave the reference's results: do
  not set it on sockets served with this persona. Without added latency Ncrack also needed
  more connections against the engine (16 of 24 logged in, against 16 of 16 on the real
  server).
- **Urgent data.** inetutils sends its `IAC DM` as TCP urgent data; `Io` has no urgent mark, so
  only the bytes are the same. The references read a client's urgent byte in line. The engine
  does so only if the caller sets `SO_OOBINLINE` on the socket it hands over: without it the
  kernel takes the urgent byte out of the stream, and a lone `IAC` left behind consumes the
  next byte. `IAC DM` is recorded, and the data before it is not discarded.
- **Races of the real servers** are not emulated: whether BusyBox flushes input sent before its
  opening (the engine uses it), its echo of a password typed within a millisecond of the prompt,
  whether typeahead sent with inetutils's first answers is echoed before or after its prompt,
  whether the echo of a line that a signal key in the same segment flushes is written (BusyBox
  writes it in about half the runs; the engine never does), and input sent a few ms after an
  accepted password, which the terminal echoes and the shell then echoes again.
- **The eighth bit after a failed attempt** with `BINARY` turned on late: inetutils strips it
  again in about seven attempts of eight and keeps it in one; the engine always strips it.
  With `BINARY` agreed in the opening (`WILL BINARY` answering the server's `DO BINARY`),
  inetutils keeps the eighth bit after a failed attempt and the engine strips it.
- **`^D` ahead of a signal key** in the same segment: the servers flush that input too; the
  engine uses it first, so it can log in, answer `Login incorrect` or (BusyBox) close where the
  real server only answers the signal.
- **`WONT TIMING-MARK`** after `WILL TIMING-MARK` ends inetutils's kludge line mode; the engine
  remembers the `WILL`. **`DONT ECHO`** sent before the server offers `ECHO`, in one segment with
  `WILL LINEMODE`, leaves echo on there and turns it off here.
- **A signal before the login program starts** (inetutils). For `abc`, `IAC IP`, `def` sent
  while the options are still being negotiated, the server echoes `abc` at once and writes no
  `^C` later; the engine holds both for the prompt and writes `IAC DM ^C` there. For `IAC IP`,
  `IAC AYT` and `^C` sent that early, the server writes `IAC DM` before the prompt and `^C`
  behind it; the engine writes both behind it.
- **Several empty names in one segment** (BusyBox): the server usually echoes them all before
  it prompts again; the engine alternates echo and prompt.
- **Where writes are cut.** The banner, the questions asked once `login` runs and BusyBox's first
  prompt leave apart, as they do on the references. Elsewhere the engine may put a line's echo,
  or `Login incorrect`, in one write with the next prompt where a server sometimes writes two.
- **Login start** (`flush_ms` 5, `prompt_ms` 40) is one number for each. On the reference a name
  sent 2 to 6 ms after the last answer was sometimes lost and sometimes used, and the values
  move with the host's load. The server's Nagle delays are not imitated.
- **Typed-ahead lines.** A shell echoes several lines sent with the password one at a time, each
  before running it; the engine echoes them together.
- **A client that closes its write side** with a name or password pending: both servers close
  without writing more; the engine writes the next prompt first.
- **An early `WILL ECHO`** (before the server asked) makes inetutils wait for the client's
  `WONT ECHO` before its banner; the engine does not wait.
- **`SLC` values the server cannot change** (`CANTCHANGE` against `CANTCHANGE` and the like)
  are acknowledged like any other; only the cases in the recordings are known to match.
- **Time to the first byte** varied from 2 ms to 1 s on the references and is not imitated.
- **LINEMODE.** The engine keeps editing lines itself whatever mode or forward mask the client
  acknowledges.
- **Echo buffer.** Several reprints of a long line in one read give the number of bytes of the
  reference but split them differently (the kernel had written part of the typed line before
  its buffer overflowed). Three `^R` on 4095 control characters are not modelled. While the
  terminal is stopped the engine keeps up to four lines of echo and 1 MiB of program output;
  what the kernel drops from more than 4 KB of held echo is not reproduced.
- **A stopped terminal.** `^D` typed while a program is blocked is ignored. In `raw` input mode
  flow control is left to the backend. Signals and `^S` in cases not recorded (other steps,
  several at once) follow the same rules, **assumed**.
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
  delay without a terminal runs. A backend that needs longer than the grace for the delivered lines loses
  the report of the ones it had not reached. That the grace values match a real server is not
  verified: they bound the honeypot, they change nothing a client sees.
- **Bounds.** `unserved_credentials_max` and the held lines have no crate test of their own. A
  client that stays but never reads may see the connection close up to `close_grace_ms` later.
- **Back-pressure granularity.** One read (`limits.read_buffer`) can queue a little more than
  `backend_queue` items before back-pressure applies.
