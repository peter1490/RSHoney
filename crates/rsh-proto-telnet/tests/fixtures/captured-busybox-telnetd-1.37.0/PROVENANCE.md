# Provenance — captured BusyBox telnetd 1.37.0 persona

Everything in this directory was read from the Golden Lab reference `inetutils-telnetd-2.6`
(variant busybox), not written from memory. Values no capture could show are listed at the end.

## Reference

| | |
|---|---|
| Lab reference | `lab/refs/inetutils-telnetd-2.6/`, service `busybox`, hostname `nwt-cam01` |
| Product | BusyBox 1.37.0 `telnetd -F -l /bin/login` with BusyBox `login` |
| Base image | `busybox:1.37.0-uclibc@sha256:7aa3d3c53cc1ed823c6a5967ebaac87700a5b0766af45ff599dbca3506c8b072` |
| Image | `rshlab/busybox-telnetd:1.37.0-uclibc`, local build, id `sha256:501480a468be…`, x86_64 |
| Captured | 2026-12-23, from a client container inside the lab network (no gateway) |

## Files

| File | What | How |
|---|---|---|
| `persona.yaml` | The engine persona | Compiled from the observations below |
| `transcripts.json` | 51 conversations | `lab/refs/inetutils-telnetd-2.6/capture.py` with `scenarios_busybox.py` |
| `real-client.json` | A login, a wrong password, a login and `exit` typed into the GNU `telnet` client | A recording relay |
| `nmap.json` | The 3 connections of `nmap -sT -sV -sC`, which names the server `BusyBox telnetd` | The same relay |

`tests/captured.rs` replays them byte for byte, except `early-data` (below).

## Where the persona values come from

| Persona value | Observation |
|---|---|
| Opening | One write, then the prompt. Negotiation from the client is never answered (`sweep-*`) |
| Window size | Probed apart: `stty size` printed `43 132` also after `WONT NAWS` |
| `negotiation.framing` | `iac-in-sb`, `three-byte-commands`, `commands`, `naws-*`, `other-sb-unterminated`, `se-and-unknown-command`, `iac-iac-and-utf8` |
| `drop_trailing_nul_per_read` | `lf-nul` against separate probes: a `NUL` is dropped only as the last byte of a segment |
| `input.tty` | `erase-kill`, `intr-*`, `susp-then-quit`, `quit-at-password`, `eof-*` |
| `login` | `three-failures`, `empty-names` (the tenth closes), `name-61`/`name-62`, `space-name`, `nul-inside`, `dash-name`, `pipelined*`, `typed-ahead-after-failure` |
| `failure_delay_ms` 3000, three attempts | `three-failures`, `unknown-user` |
| `timeouts` | `silent`, `login-timeout`, `login-timeout-password`: 60 s |

## What depends on a race, and what was done about it

- **Input sent before the opening.** Login may flush it or not: `data-only` recorded it being
  used as the user name, `early-data` (same bytes, with the negotiation answers) recorded it
  echoed and thrown away. The engine uses it; `early-data` is left out of the byte comparison.
- **The password prompt.** BusyBox login writes `Password: ` before it switches echo off; a
  client that sends within about a millisecond can see its password echoed (seen once in three
  attempts in an earlier run). The scenarios wait 200 ms after the prompt, as a person would,
  and the engine never echoes a password.

## Not captured

`idle_secs`, the limits (`limits.*`), and what follows a successful login.
