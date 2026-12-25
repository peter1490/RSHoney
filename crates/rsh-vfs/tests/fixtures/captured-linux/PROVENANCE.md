# Provenance of `results.txt`

What Linux did for each operation of `tests/reference/scenarios.txt`, compared with rsh-vfs
by `tests/reference_fs.rs`.

- **Command:** `tests/reference/capture.sh` (which runs `tests/reference/run.pl` in a
  privileged container with no network).
- **Date:** 2026-12-24 (UTC).
- **Image:** the reference image of `rsh-clishell`
  (`crates/rsh-clishell/tests/reference/debian/Dockerfile`, built from
  `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  with the Debian snapshot of 2026-11-23).
- **Versions:** Debian 13.8, perl 5.40.1, coreutils 9.7-3, e2fsprogs 1.47.2-3+b12, mount
  2.41.5-0+deb13u1. The file-system code is the host kernel's (Linux 6.18.44), not a
  Debian kernel: errors and access-time rules belong to the kernel, so a persona of another
  kernel series is assumed to behave the same. The local build suffix of the kernel release is
  left out of `results.txt`.
- **File systems:** tmpfs and ext4 (a 16 MiB image on a loop device), each mounted with
  `relatime`, `strictatime` and `noatime`; one section of `results.txt` per combination.
  rsh-vfs is compared with the ext4 sections. tmpfs differs from ext4 in one scenario: it
  moves the access time on a read of no bytes (`atime_empty_read`).

The operations run as root. Permission errors of an unprivileged user
(`fs.protected_hardlinks` among them) were not captured.
