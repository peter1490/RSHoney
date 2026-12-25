# Provenance — captured GNU inetutils telnetd 2.6 persona

Everything in this directory was read from the Golden Lab reference `inetutils-telnetd-2.6`
(variant a), not written from memory. Values no capture could show are listed at the end.

## Reference

| | |
|---|---|
| Lab reference | `lab/refs/inetutils-telnetd-2.6/`, service `telnet`, hostname `nwt-term01` |
| Product | GNU inetutils telnetd, Debian 13 package `inetutils-telnetd=2:2.6-3+deb13u3`, started by `inetutils-inetd` through `tcpd` with util-linux `login` 2.41.5 (PAM 1.7.0) |
| Base image | `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`, packages from snapshot.debian.org `20261123T000000Z`, Debian 13.8 |
| Image | `rshlab/inetutils-telnetd:2.6-3-deb13u3`, local build, x86_64: id `sha256:66c89093720e…` for the captures of 2026-12-23; `sha256:8b77bc0f1bba…`, rebuilt from the same pinned sources, for those of 2026-12-24 |
| Configuration | The package's inetd line enabled with `update-inetd --enable telnet`; no `/etc/pam.d/remote`, so PAM uses the `other` stack |
| Captured | 2026-12-23, and 2026-12-24 UTC (the conversations added for typing during a delay, `^S`, the server's `BINARY`, `LOGOUT`, options offered unasked, wrong answers, commands next to `CR`, the reprint buffer, the two client sessions on port 23, and `followups.json`; later that day the THC-Hydra and Ncrack sessions and the last 30 conversations of `followups.json`), from a client container inside the lab network (no gateway): the server saw `10.231.20.50` |

## Files

| File | What | How |
|---|---|---|
| `persona.yaml` | The engine persona | Compiled from the observations below |
| `transcripts.json` | 159 conversations: every event with its time, direction and bytes | `lab/refs/inetutils-telnetd-2.6/capture.py` with `scenarios_inetutils.py` |
| `followups.json` | 123 conversations on the login program's start, refused options, typeahead, echo, long lines, `^D` and `^S`, `LINEMODE`, the time limit, signal keys behind typed lines, input behind a wrong password and the eighth bit with `BINARY` turned on late | the same recorder with `followups_inetutils.py` |
| `real-client.json` | Three sessions of the GNU `telnet` client (a wrong password, a login and `exit` on a pseudo-terminal), one of THC-Hydra and two of Ncrack (below) | A recording relay between client and server; the tools: a packet capture on the client, `pcap2transcript.py` |
| `nmap.json` | The 9 connections of `nmap -sT -sV -sC --version-intensity 7` | The same relay |

`tests/captured.rs` replays them byte for byte, with the captured client pauses, and fails too
if the engine has sent something the server had not yet sent when the client spoke (checked when
the client waited 5 ms or more). The exceptions: of `reprint-ring-four` only the number of bytes
is compared, `blind0` is left out, and in `rtt20`, `n-iac-nul` (below) and `ncrack-wrong`
(Ncrack closed before `login` wrote its next prompt) the engine may send early.

## The client sessions

| id | Client | Port it was connected to |
|---|---|---|
| `real-inetutils-telnet` | GNU inetutils `telnet` 2.5 | Not 23 (it waited for the server, which GNU `telnet` does only on other ports); the number was not recorded |
| `gnu-port-23` | GNU inetutils `telnet` in a container on the lab network, `telnet 127.0.0.1` | 23 of the relay: the client speaks first |
| `gnu-port-23-binary` | The same with `-8` | 23 of the relay |

| `hydra-good` | THC-Hydra 9.5 (`hydra -t 1`), a right password | 23 of the server |
| `ncrack-good`, `ncrack-wrong` | Ncrack 0.7, one connection and one attempt | 23 of the server |

`gnu-port-23` and `gnu-port-23-binary` were recorded on 2026-12-24 with
`lab/refs/inetutils-telnetd-2.6/realclient.py`, the tool sessions on 2026-12-24 with `tcpdump`
in the client's container and `pcap2transcript.py`.

## Where the persona values come from

| Persona value | Observation |
|---|---|
| `negotiation.opening` | Four writes, each waiting for the answers to the one before. A silent client is left alone (seen for over 200 s) |
| `pause_ms: 1` behind `start_login`; the banner in a step of its own | `telnetd` starts `login` between its answer to `WILL LINEMODE` and the next questions (`hydra-good`, under 1 ms or, held by Nagle, about 40 ms apart), and writes the banner on its own: a segment of its own in 246 of 267 recorded conversations that got it. THC-Hydra reads a segment only as far as its first subnegotiation (see "Attack tools") |
| `linemode.on_remote_enabled` `when: {not_will_received: [timing_mark]}` | `do-again` and `linemode-after-tm`: no `MODE` for `WILL LINEMODE` behind `WILL TIMING-MARK`; `linemode-after-do`, without it: `MODE` |
| `login.linemode_keeps_echo` | After `DONT ECHO` the name is echoed in `echo-offer`, `echo-offer-wont`, `echo-late-lm`, `echo-agree`, `echo-toggle`, and not in `echo-plain` and `echo-before-lm` |
| `login.restores_strip` | `bin-high-fail`, `bin-dash`, `bin-high-again`; `bin-delay` and `bin-early` for `BINARY` turned on during the delay and before `login` started. A race, see below |
| `login.discard_typeahead.password` | `typed-silent`, `typed-silent2`, `typed-silent-lines`, `typed-silent-stop` |
| A signal key takes the complete lines before it in its read (engine rule) | `sig-name-*`, `sig-two-lines`, `sig-pw-*`; `sig-literal`: behind `^V` it is not one |
| Which answers each step waits for | `only-new-environ-old`, `both-environ`, `mute-status-answer`, `refuse-all` |
| `ttype_cycle` | The `ttype-*` conversations. The known names are the entries of the reference's `/usr/share/terminfo`, without `Eterm` and `Eterm-color`: a name is compared in lower case (`XTERM-256COLOR` and `xterm-xfree86` were accepted at the first answer, `Eterm` and `xterm-kitty` were asked again) |
| `options`, `unlisted` | `sweep-do`, `sweep-will`, `sweep-dont`, `sweep-wont`, `early-unknown`, `logout`, `timing-mark-*` |
| `status`, `linemode` | `status*`, `lflow-and-linemode`, and the `SLC` list of the GNU client in `real-client.json` |
| `status.pending` | `status-before-answers`: the options asked for and not yet answered are listed |
| `linemode.on_remote_enabled_unasked` (`MODE 0x10`) | `early-linemode`, `early-lflow-linemode`, `early-gnu-client`, `gnu-port-23*`; `sweep-will` and `linemode-late-slc` show `0x03` for a `WILL` that follows the server's `DO` |
| Where `SB LFLOW` comes; `WONT BINARY` | `early-lflow*`, `early-do-binary`, `early-will-binary`, `early-both-binary`, `gnu-port-23*`, `early-putty-client` (negotiation in the order PuTTY sends it, written by the scenario) |
| `answer_prefix`, `ttype_cycle.other_answer_ends` | `sb-answer-*`, one option wrong at a time: `TTYPE` and `TSPEED` go on whatever they say, `XDISPLOC`, `NEW-ENVIRON` and `ENVIRON` count only as `IS` |
| `command_ends_cr_swallow` | `cr-command-lf` |
| `binary_unconverted`, `binary_raw_newlines`, `read_restores_modes` | `binary-*`: after `DO BINARY` the newline is not turned into `CR LF`, for echo and `login`'s texts, until `login` puts the modes back after a line; asked during the failure delay it stays |
| Typing while `login` waits after a failure | `delay-type-*` |
| `^S` holds what programs write, `^Q` releases | `stop-*`, `flow-control`; `prompt_before_setup` is false: typeahead behind a held `Password: ` is not echoed (`stop-typeahead-name`) |
| `DO LOGOUT` ends at once | `logout`, `logout-first`, `logout-opening`, `logout-session` |
| `c_strings` | `nul-in-name`, `nul-in-password` |
| Empty and odd subnegotiations | `sb-empty`, `sb-option-iac`, `sb-option-command` |
| `tty.echo_buffer` 4096 (default) | `reprint-ring-text`, `reprint-ring-control`, `reprint-ring-four` |
| `extra_newline_at: 4095` | `very-long-line`, and names of 255 to 4096 bytes probed apart: one extra newline from 4095 on |
| Urgent data from a client | `urgent-data`: the byte is read in line |
| Banner | Every conversation that reaches the prompt |
| `subneg_when_disabled: record_only` | Probed apart: after `WONT NAWS`, `SB NAWS 132x43` left `stty size` at `0 0` (with NAWS agreed it printed `43 132`) |
| A command inside a subnegotiation ends it | `iac-in-sb`: the `AYT` was answered and the rest was data |
| `negotiations_per_option: 4096` | `negotiation-flood`: 300 `DO 99` got 300 `WONT 99`; the server has no budget, the number is the honeypot's own bound |
| `input.tty`, `commands.as_input` | `erase*`, `kill`, `word-erase`, `reprint`, `literal-next`, `flow-control`, `intr-at-login`, `susp-quit-at-login`, `signal-at-password`, `eof-*`, `commands`, `ip`, `brk`, `ao`, `abort-susp`, `ec-el`; tab widths also probed separately |
| Line endings and 8th bit | `line-endings`, `cr-nul-inside`, `lf-nul`, `iac-iac-data`, `eighth-bit`, `binary-input` |
| `login` | `good*`, `unknown-user`, `empty-*`, `dash-name`, `five-failures`, `pipelined*`, `typed-ahead-after-failure`, `early-data` |
| `failure_delay_ms` 2000 ±50 % | 160 timed failures: min 1273, p5 1509, p25 1808, p50 2072, p75 2257, p95 2573, max 2733, mean 2029 ms |
| `timeouts` | `login-timeout`, `login-timeout-password`: 60 s, then the text and the close; not reset by input |
| `start_login: {flush_ms: 5, prompt_ms: 40}` | `rtt*`, `blind*`, `blindname*`: typeahead sent with the answers is thrown away when they come at once and used when they come 20 ms or later. Probed apart, a name sent 0 to 60 ms after the last answer, five times each: all dropped at 0 and 1 ms, mixed from 2 to 6, all used from 8. 40 ms is the time from the banner to the first prompt for a client that answers at once (the kernel holds the prompt until the banner is acknowledged) |
| `await_negotiation` for `ECHO` only `if_remote: [naws]`; `assume_remote: [echo]` | `noecho-*`, `echo-not-naws`, `naws-then-nothing-sga`, `late-wont-echo`, `late-will-echo` |
| `login_secs` runs from the start of the login program | `tmo-delay`, `tmo-naws-late` (window size sent after 8 s: the limit still ends at 60 s from the connection), `tmo-naws-never` (closed at 60 s without a text) |
| `login_ends_stopped` unset | `tmo-stopped-pw`, `tmo-stopped-fail`, `tmo-stopped-long-start`: a login program held by `^S` stays past the limit and ends when `^Q` lets it write |
| `discard_typeahead.success` | `pwcmd-*`, `pwmany`: a command in the segment of the accepted password is neither echoed nor run |
| `restores_echo`, `echo_while_unanswered` | `noecho-delay`, `dontecho-delay`, `dont-echo-name`, `echo-refused`, `late-*` |
| `on_remote_refused` of `timing_mark`; `status.omit_remote` | `noecho-refuse`, `noecho-do-status`, `late-wont-echo`; `late-status` |
| `linemode.mode_mask` 0x1b, `mode_ack_masked`, `mode_trailer`, `MODE` sent as the server's | `lm-mode`, `lm-mode-same`, `lm-ff` |
| `linemode.slc_table` | `lm-slc0-var` (before and after the first request for the defaults), `lm-slc0-default`, `lm-two-defaults`, `lm-variable-after-*`; a setting already held gets nothing (`lm-same-*`), a request for a default gets the server's own (`lm-level-default`); `max_triplets` 33 from `lm-many` and `lm-two-defaults`; `max_function` 18 from `lm-func-high` |
| `SB LINEMODE` is read although the server said `DONT` and no `WONT` came | `lm-early` and the other `lm-*` |
| `tty` kill and word erase through the echo buffer (`echo_replay` 3807) | `kill-*`, `werase-long`, `werase-2000`: past 1365 columns only the rest modulo the buffer is written, and the newest 3807 operations again before the next output |
| `tty.latin1_words` | `bin-werase`, `bin-werase-times`: with `BINARY` on, so that bytes above 0x7f reach the editor, `^W` behind `ab \xe9t\xe9` erases three columns and behind `ab \xe9\xd7\xe9` one (`×` ends a word) |
| Text handed over by `^D` cannot be erased or reprinted; its newline | `eof-hold-*`, `eof-text-ahead*` |
| Signals and rejected names with text behind them | `intr-and-text2`, `susp-and-text`, `flood-dash*` |
| `^S` across the failure delay: what was typed meanwhile is flushed | `d-stop-*`, `s-stop-dash5` |

## Attack tools (2026-12-24, load average about 20 on 4 cores)

The runs below were made on the lab path, without added latency. They do not hold over a path
with a round-trip time: in a review at 20 to 80 ms, with `TCP_NODELAY` on the engine's socket,
Ncrack often missed the engine's prompt and sent no name, and Hydra found the password on the
engine and not on the reference. The reference's writes are held by Nagle for a round trip;
the engine's are not (not in the fixtures). The same review measured a difference without added
delay: with Ncrack, 16 of 16 connections logged in on the reference and 16 of 24 on the engine.

- **THC-Hydra 9.5**, `-t 1`, one right password. Against the reference it was found in 13 of 16
  runs. Hydra never answered the questions behind the `LINEMODE` subnegotiation in 6 of the 20
  connections of those runs; in all 6 the two segments had left within 0.35 ms of each other.
  Against the engine without `pause_ms: 1` it was found in none of 7 runs, with it in 20 of 20.
- **Ncrack 0.7**, one connection and one attempt: finds the right password and reports nothing
  for a wrong one, on the reference and the engine.
- **`nmap --script telnet-brute`** finds the same account on both.
- **Medusa 2.2** recognises neither ("Failed to identify logon prompt").

## What varies on the real server and is not emulated

- **Time to the opening.** 2 to 10 ms after an idle server, about 700 ms (1 s in the nmap run)
  for a connection that follows another closely. The replay does not compare the time to the
  first byte.
- **Typeahead sent with the first answers** is echoed before the first prompt or after it
  (`blind0` recorded after, the earlier runs of the same bytes before). The engine writes it
  before.
- **Nagle.** The server's banner or prompt can wait in the kernel for the client to
  acknowledge the bytes before it (`rtt20`, `n-iac-nul`: it left with the client's next
  bytes). The engine writes at once, which tools can see over a path with latency (see
  "Attack tools").
- **Where writes are cut** otherwise: the engine may put a line's echo, or `Login incorrect`,
  in one write with the next prompt where the server sometimes writes two.
- **The eighth bit after a failed attempt**, `BINARY` turned on after `login` started: stripped
  again in 14 of 16 repeats of the exchange (8 with a name, 8 with an empty one) and kept in 2.
  The engine strips it. The scenario with an empty name (`bin-high-empty`) recorded the rarer
  outcome both times it ran; it is in the script and not in the fixtures.
- **Kernel release and pty number** in the banner are those of the lab host: the persona holds
  the captured text (`pts/0`). Every captured session got `pts/0` because they ran one at a
  time.
- **Urgent data.** The `IAC DM` of a flushed terminal is sent as TCP urgent data. The bytes are
  reproduced; the urgent mark is not, `Io` cannot express it.

## Not captured

`login_secs` beyond one minute, `idle_secs`, the limits (`limits.*`, `reprint_max_bytes` and
`output_buffer_max` among them: they are the honeypot's own), what follows a successful login
(the shell is the backend's), and the behaviour of the server for `AUTHENTICATION` or `ENCRYPT`
exchanges past the first reply to each. Also not reproduced:

- **A client that closes its write side** with a name or a password pending: the server closes
  without writing more; the engine writes the next prompt first. Probed apart, not in the
  fixtures.
- **`WILL ECHO` sent before the server asked** makes the server wait, with no banner, for the
  client's `WONT ECHO` (watched for 6 s); the engine goes on without it. Probed apart.
- **Typed lines after an accepted password**, sent a few ms later, are echoed by the terminal
  and again by the shell when it reads them. The engine echoes them once.
- **Several reprints of a long line in one read** (`reprint-ring-four`, the same bytes in three
  runs): the server writes 3417 bytes, the engine the same number. The real split depends on how
  much of the typed line the kernel had already written when its echo buffer overflowed.
- **Three `^R` on a line of 4095 control characters** in one read were probed (11421 bytes) and
  are not modelled or recorded.
