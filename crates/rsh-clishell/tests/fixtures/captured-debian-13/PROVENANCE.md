# Debian 13 reference: bash and dash

## Reference

- Image: `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  with the packages of `tests/reference/debian/Dockerfile`, all from the Debian snapshot
  archive at `20261123T000000Z`. Architecture x86_64.
- Versions: bash 5.2.37-2+b10, dash 0.5.12-12, coreutils 9.7-3, util-linux
  2.41.5-0+deb13u1, procps 2:4.0.4-9, iproute2 6.15.0-1, net-tools 2.10-1.3, curl
  8.14.1-2+deb13u7, wget 1.25.0-2, busybox 1:1.37.0-6+b9, openssh 1:10.0p1-7+deb13u4,
  findutils 4.10.0-3, grep 3.11-4, sed 4.9-2+deb13u1, mawk 1.3.4.20250131-1, openssl
  3.5.9-1~deb13u1, adduser 3.152, passwd 1:4.17.4-2, sudo 1.9.16p2-3+deb13u5.
- Date of the captures: 2026-12-24 (UTC).

## Commands

    docker build -t rsh-clishell-reference:trixie tests/reference/debian
    python3 tests/reference/capture.py debian

`capture.py` starts one privileged container on an internal network without internet.
`runner.sh` sets up the "server" (`setup.sh`: an `admin` user, two lab passwords, an
authorised key, a history, a web page), serves the download files with BusyBox `httpd` on
198.51.100.23, takes a snapshot of the filesystem, then runs every corpus line under
`bash -c` and under `sh -c` (dash) in a fresh overlay copy (`sandbox.sh`), with the
environment an OpenSSH `exec` request gives root (SHELL, PWD, LOGNAME, MOTD_SHOWN, HOME,
SSH_CONNECTION, USER, SSH_CLIENT, PATH) and the C locale.

Extra probes, taken by hand from the same image on the same day with `docker run --rm
--network none`: `uname --help`, `openssl list -1 -commands`, `openssl passwd` and digest
vectors (copied into the tests of `src/shell/openssl.rs`), `adduser` errors and streams,
`.` of a missing file under dash and bash, `set` under an emptied environment, and `clear`
with `TERM` set to `xterm`, `xterm-256color`, `linux`, `vt100` and `screen`.

How an interactive login shell and a script file name themselves in their errors, with the
failing lines on standard input:

    bash -c 'exec -a -bash bash -i' < lines
    bash -c 'exec -a -sh dash -i' < lines
    printf '. /tmp/s.sh\nbash /tmp/s.sh\nsh /tmp/s.sh\n' | bash -c 'exec -a -bash bash -i'

They give `-bash: …` (no line number), `-sh: <lines read>: …` for dash, `-bash: …` for a
sourced file and `<script>: line <n>: …` (`<script>: <n>: …` for dash) for a script run.

## Further captures (same image, 2026-12-24 UTC)

All in unprivileged containers without network (`docker run --rm --network none`):

- `extra-bash.json`, `extra-dash.json`: the lines of `tests/corpus-extra/`, run by
  `python3 tests/reference/probe.py debian`;
- `<program> --help` and `--version` of the utilities the dialect answers them for, and each
  program of `PATH` run without arguments with nothing on standard input (the
  `*.help_output`, `*.version_output`, `*.bare_output` and `*.bare_error` texts);
- `busybox <applet> --nosuch` and `-Q` (the `busybox.<applet>.invalid_option` texts, from
  BusyBox 1:1.37.0-6+b9; the other `busybox.*` texts are those of the BusyBox reference);
- `[`, `test` and `let` mistakes, `awk` `substr` and `exit`, `set -x`, and, on a
  pseudo-terminal, `history` after commands typed over several lines.

`differences-*.txt` also lists the lines of the extra captures that differ.

## Files

| File | What it is | Taken from |
|---|---|---|
| `cases-bash.json`, `cases-dash.json` | status, stdout, stderr and time of every corpus line | `capture.py` |
| `fs.json` | the filesystem the lines ran on | the snapshot (`snapshot.case`) |
| `facts.txt` | `uname`, `nproc`, `ip`, `ss`, `df`, `lscpu`, `busybox --list` and `--help` | the snapshot; the BusyBox sections were appended by a separate run of the same image |
| `persona.json` | the machine those facts describe | written from `facts.txt` and `cases-*.json` |
| `bash.yaml`, `dash.yaml` | the dialects | written from `cases-*.json` and the probes |

## Substituted or filtered

- The kernel release and version are replaced by `6.12.57+deb13-amd64` and
  `#1 SMP PREEMPT_DYNAMIC Debian 6.12.57-1 (2025-11-05)`: a container has no kernel of its
  own, and the host's would name the capture machine.
- `/proc/cpuinfo`, `meminfo`, `uptime`, `loadavg`, `version`, `partitions` and the DMI vendor
  are fixed files mounted over the sandbox; their lines are removed from mount tables.
- The host's processor and memory figures are those of the capture machine as the container
  saw them.

`persona.json` describes the capture container: its addresses, sockets (Docker's resolver on
127.0.0.11 among them) and processes are not those of a server. It is what the comparison
needs; do not deploy it as it is.

## Verified and assumed

A text or layout is **verified** where a corpus line prints it and the comparison
(`tests/corpus.rs`) finds it equal. Lines that differ are listed, with the reason, in
`differences-bash.txt` and `differences-dash.txt`.

**Assumed** (not captured):

- every text of a dialect that no corpus line or probe prints, including the errors of
  options and failures the corpus does not reach;
- the line editor, key bindings, history recall and terminal behaviour;
- the process list and the sessions (`ps`, `top`, `who`, `w`, `last` show the persona's);
- the banner and prompt of an interactive login (an earlier `sshd` probe, not repeated
  here);
- sub-second parts of file times, and change and access times (taken equal to the
  modification time);
- `date -s`, job notices at a prompt, and `ulimit` values other than those printed;
- `clear` under other `TERM` values (it answers as for `xterm`);
- what `busybox wget`, `tftp` and `ftpget` print while they transfer and fail: taken from
  the BusyBox 1.37.0 reference (same release), and silence when `tftp` or `ftpget` succeeds;
- arm64: nothing here was captured on arm64.

## Artefacts of the capture

The sandbox is a container: `systemctl` and `service` say they run in a chroot, `chattr`
is refused by the overlay, directory link counts and sizes are the overlay's, and there is
no systemd, no logged-in session and no network beyond the two lab addresses. The emulator
does not reproduce these; they are listed as differences.
