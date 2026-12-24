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
| Captured | 2026-12-23, and 2026-12-24 UTC (the conversations added for typing during a delay, `^S`, the server's `BINARY`, `LOGOUT`, options offered unasked, wrong answers, commands next to `CR`, the reprint buffer, and the two client sessions on port 23), from a client container inside the lab network (no gateway): the server saw `10.231.20.50` |

## Files

| File | What | How |
|---|---|---|
| `persona.yaml` | The engine persona | Compiled from the observations below |
| `transcripts.json` | 159 conversations: every event with its time, direction and bytes | `lab/refs/inetutils-telnetd-2.6/capture.py` with `scenarios_inetutils.py` |
| `real-client.json` | A wrong password, a login and `exit` typed into the GNU `telnet` client on a pseudo-terminal, three sessions (below) | A recording relay between client and server |
| `nmap.json` | The 9 connections of `nmap -sT -sV -sC --version-intensity 7` | The same relay |

`tests/captured.rs` replays all of them byte for byte, with the captured client pauses, with one
exception: of `reprint-ring-four` only the number of bytes is compared (below).

## The client sessions

| id | Client | Port it was connected to |
|---|---|---|
| `real-inetutils-telnet` | GNU inetutils `telnet` 2.5 | Not 23 (it waited for the server, which GNU `telnet` does only on other ports); the number was not recorded |
| `gnu-port-23` | GNU inetutils `telnet` in a container on the lab network, `telnet 127.0.0.1` | 23 of the relay: the client speaks first |
| `gnu-port-23-binary` | The same with `-8` | 23 of the relay |

The last two were recorded on 2026-12-24 with `lab/refs/inetutils-telnetd-2.6/realclient.py`.

## Where the persona values come from

| Persona value | Observation |
|---|---|
| `negotiation.opening` | Four writes, each waiting for the answers to the one before. A silent client is left alone (seen for over 200 s) |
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
| `timeouts` | `login-timeout`, `login-timeout-password`: 60 s from the first prompt, then the text and the close; not reset by input |

## What varies on the real server and is not emulated

- **Time to the opening.** 2 to 10 ms after an idle server, about 700 ms (1 s in the nmap run)
  for a connection that follows another closely. The replay does not compare the time to the
  first byte.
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

- **Several reprints of a long line in one read** (`reprint-ring-four`, the same bytes in three
  runs): the server writes 3417 bytes, the engine the same number. The real split depends on how
  much of the typed line the kernel had already written when its echo buffer overflowed.
- **Three `^R` on a line of 4095 control characters** in one read were probed (11421 bytes) and
  are not modelled or recorded.
