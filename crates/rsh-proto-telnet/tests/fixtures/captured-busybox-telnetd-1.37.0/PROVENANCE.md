# Provenance — captured BusyBox telnetd 1.37.0 persona

Everything in this directory was read from the Golden Lab reference `inetutils-telnetd-2.6`
(variant busybox), not written from memory. Values no capture could show are listed at the end.

## Reference

| | |
|---|---|
| Lab reference | `lab/refs/inetutils-telnetd-2.6/`, service `busybox`, hostname `nwt-cam01` |
| Product | BusyBox 1.37.0 `telnetd -F -l /bin/login` with BusyBox `login` |
| Base image | `busybox:1.37.0-uclibc@sha256:7aa3d3c53cc1ed823c6a5967ebaac87700a5b0766af45ff599dbca3506c8b072` |
| Image | `rshlab/busybox-telnetd:1.37.0-uclibc`, local build, x86_64: id `sha256:501480a468be…` for the captures of 2026-12-23; `sha256:0241cb56ed4e…`, rebuilt from the same pinned image, for those of 2026-12-24 |
| Captured | 2026-12-23, and 2026-12-24 UTC (the conversations added for typing during a delay, tabs, `^S`, commands split between reads, C strings and name lengths, the reprint buffer, the two client sessions on port 23, and `followups.json`), from a client container inside the lab network (no gateway) |

## Files

| File | What | How |
|---|---|---|
| `persona.yaml` | The engine persona | Compiled from the observations below |
| `transcripts.json` | 93 conversations | `lab/refs/inetutils-telnetd-2.6/capture.py` with `scenarios_busybox.py` |
| `followups.json` | 57 conversations on input typed ahead of the shell, empty names, long lines, names with control characters, the time limit, signal keys behind typed lines, text behind a signal key during the failure delay, and runs of `AYT` | the same recorder with `followups_busybox.py`, 2026-12-24 |
| `real-client.json` | A wrong password, a login and `exit` typed into the GNU `telnet` client: one session on a port other than 23 (number not recorded), and `gnu-port-23`, `gnu-port-23-binary` (`-8`) on port 23 of the relay, where the client speaks first | A recording relay; the last two with `lab/refs/inetutils-telnetd-2.6/realclient.py` |
| `nmap.json` | The 3 connections of `nmap -sT -sV -sC`, which names the server `BusyBox telnetd` | The same relay |

`tests/captured.rs` replays them byte for byte, except `early-data`, `sig-name-susp` and
`sig-name-intr` (below); of `reprint-ring-four` only the number of bytes is compared. It fails
too if the engine has sent something the server had not yet sent when a client that waited 5 ms
or more spoke (`delay-intr-text` excepted: `login` took 26 ms to write its first prompt there).

## Where the persona values come from

| Persona value | Observation |
|---|---|
| Opening; `pause_ms: 1` | One write of negotiation; `login` writes the prompt, which left in a segment of its own in 146 of 155 recorded conversations, about 1 ms later (median). Negotiation from the client is never answered (`sweep-*`). THC-Hydra (see "Attack tools") |
| Window size | Probed apart: `stty size` printed `43 132` also after `WONT NAWS` |
| `negotiation.framing` | `iac-in-sb`, `three-byte-commands`, `commands`, `naws-*`, `other-sb-unterminated`, `se-and-unknown-command`, `iac-iac-and-utf8` |
| `drop_trailing_nul_per_read` | `lf-nul` against separate probes: a `NUL` is dropped only as the last byte of a segment |
| `input.tty` | `erase-kill`, `intr-*`, `susp-then-quit`, `quit-at-password`, `eof-*` |
| `login` | `three-failures`, `empty-names` (the tenth closes), `name-61`/`name-62`, `space-name`, `nul-inside`, `dash-name`, `pipelined*`, `typed-ahead-after-failure` |
| `failure_delay_ms` 3000, three attempts | `three-failures`, `unknown-user` |
| `timeouts` | `silent`, `login-timeout`, `login-timeout-password`: 60 s |
| `commands.ayt_skips_adjacent` | `ayt-1` to `ayt-12`: 1, 2, 3, 4, 5, 6, 8 and 12 `IAC AYT` in one segment get 1, 1, 2, 2, 3, 3, 4 and 6 answers. Anything in between resets (`ayt-nop-ayt`, `ayt-x-ayt`, `ayt-ff-ayt`, `ayt-will-ayt`, `ayt-naws-ayt`), and so does a new read (`ayt-split`, `ayt-run-twice`) |
| A signal key takes the complete lines before it in its read (engine rule) | `sig-name-*`, `sig-pw-*` |
| Text behind `^C` or `^\` during the failure delay is echoed, then the connection ends | `delay-intr-text`, `delay-quit-text`, `delay-intr-lines` |
| `tty.expand_tabs` | `tab-*`: echo and the shell's output alike, to the next multiple of eight from the margin; a tab is erased with one `BS` per column |
| `framing.drop_partial_at_read_end` | `split-*`: a sequence cut between two reads is dropped, except an `IAC` alone |
| `command_ends_cr_swallow` | `cr-command-lf` |
| `prompt_before_setup` on the password step | `stop-typeahead-name`, `stop-typeahead-other`, `stop-intr-blocked`: while `Password: ` is held by `^S`, typed text is echoed and `^C` still ends the connection |
| Typing while `login` waits after a failure | `delay-type-*` |
| `^S` holds what programs write, `^Q` releases | `stop-*` |
| `c_strings`, `username_max`, `username_first_word` | `nul-in-name`, `nul-in-password`, `name-padded-61`, `name-padded-62` (the bound is on the line behind its leading blanks), `name-led-long`, `name-vertical-tab` |
| `tty.echo_buffer` 4096 (default) | `reprint-ring-four` (3417 bytes; the split between typed echo and reprint is the kernel's and is not reproduced) |
| `session.typeahead_after_output_ms` | `pwcmd-*`, `pwpart-*`, `pwsep100`: a command sent with the password is echoed by the shell after its prompt. The 1000 ms is the honeypot's bound for a backend that writes nothing |
| `login_ends_stopped` | `tmo-stopped-pw`, `tmo-stopped-fail`, `tmo-name-held`: closed at 60 s without a text while `^S` holds the terminal; `tmo-delay` |
| `latin1_words`, kill and word erase through the echo buffer | `werase-*`, `kill-*` |
| Empty names are counted across the connection | `empties-then-fail`, `empty-nine` |
| A name starts at its first character that is not blank | `name-ctrl-lead`, `name-ctrl-only`, `name-esc` |

## What depends on a race, and what was done about it

- **Input sent before the opening.** Login may flush it or not: `data-only` recorded it being
  used as the user name, `early-data` (same bytes, with the negotiation answers) recorded it
  echoed and thrown away. The engine uses it; `early-data` is left out of the byte comparison.
- **The password prompt.** BusyBox login writes `Password: ` before it switches echo off; a
  client that sends within about a millisecond can see its password echoed (seen once in three
  attempts in an earlier run). The scenarios wait 200 ms after the prompt, as a person would,
  and the engine never echoes a password.

- **Several lines typed ahead of the shell** are echoed by it one at a time, each before it is
  run; the engine echoes them together. Probed apart, not in the fixtures.
- **A signal key in the segment of a name line.** The echo of the line is written before the
  flush or lost to it, each in about half of 15 runs: `sig-name-susp` and `sig-name-intr` recorded
  it written, `sig-name-susp-2` and `sig-name-intr-2` (the same scripts) lost. The engine never
  writes it.
- **Several empty names in one segment** are usually echoed before the prompts that follow
  them; the engine alternates. Probed apart, not in the fixtures.

## Attack tools (2026-12-24, load average about 20 on 4 cores)

The runs below were made on the lab path, without added latency.

- **THC-Hydra 9.5**, `-t 1`, one right password, found it in every run on both sides. A run
  takes about 0.7 s, or 6.6 s when Hydra misses the first prompt (seen in a capture with the
  negotiation and the prompt 0.1 ms apart). Slow runs: 1 of 6 on the reference; on the engine
  4 of 5 without `pause_ms: 1` and 2 of 8 with it.
- **Ncrack 0.7** finds the right password and reports nothing for a wrong one, and
  **`nmap --script telnet-brute`** finds the same account, on both sides.

## Not captured

`idle_secs`, the limits (`limits.*`), and what follows a successful login.
