# BusyBox 1.37.0 reference: ash

## Reference

- Image: `busybox:1.37.0@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028`,
  x86_64. BusyBox prints itself as `v1.37.0 (2024-09-26 21:31:42 UTC)`.
- Date of the captures: 2026-12-24 (UTC).

## Commands

    docker pull busybox:1.37.0
    python3 tests/reference/capture.py busybox

As for Debian (see `../captured-debian-13/PROVENANCE.md`): the same `runner.sh`, `setup.sh`
and `sandbox.sh`, run in a privileged container of this image on an internal network, every
corpus line under `sh -c` with the same environment.

Extra probes, taken by hand from the same image on the same day with `docker run --rm
--network none`: `<applet> --help` for every applet (the `data.usage` texts), `adduser`,
`xxd`, `hexdump` and `strings` (their outputs are copied into the tests of
`src/shell/dumps.rs` and the dialect), `dd` summaries, `return`, `.`, `base64 -d` of bad
input, `set +o history`, `crontab`, `grep -P`, `xargs -L`, `find -printf`, `clear`.

The names in front of errors, with the failing lines on standard input of
`(exec -a -sh /bin/sh -i)` and a script file run with `sh`: an interactive shell says
`-sh: …`, a script `<script>: line <n>: …` (`<script>: cd: line <n>: …` for `cd`), `-c`
`sh: …`.

## Further captures (same image, 2026-12-24 UTC)

All in unprivileged containers without network (`docker run --rm --network none`):
`extra-ash.json` (the lines of `tests/corpus-extra/`, run by
`python3 tests/reference/probe.py busybox`), each program of `PATH` run without arguments
with nothing on standard input (`*.bare_output`, `*.bare_error`), `<applet> --nosuch`, the
mistakes of `[` and `test`, `awk` `substr` and `exit`, and `crontab` without a file.

## Files

`cases-ash.json`, `fs.json`, `facts.txt`, `persona.json` and `ash.yaml`, as described for
Debian.

## Substituted or filtered

As for Debian: the kernel release and version, the fixed `/proc` files and their mount
lines.

`persona.json` describes the capture container and records no socket (BusyBox has no `ss`,
which the facts were read with), so `netstat` prints its headings only. Do not deploy it as
it is.

## Verified and assumed

A text or layout is **verified** where a corpus line prints it and the comparison
(`tests/corpus.rs`) finds it equal. Lines that differ are listed, with the reason, in
`differences-ash.txt`.

**Assumed** (not captured):

- every text no corpus line or probe prints;
- the interactive banner, the prompt, the line editor and history;
- the process list and sessions;
- `MOTD_SHOWN` is left out of the environment: PAM sets it on the Debian system the capture
  borrowed its environment from, and a BusyBox system has no PAM;
- `adduser`'s prompt for a password (it is a miss);
- the order of `lsattr`'s columns but for `e` (e2fsprogs' order);
- silence when `tftp` or `ftpget` succeeds;
- sub-second times; change and access times;
- arm64: nothing here was captured on arm64.
