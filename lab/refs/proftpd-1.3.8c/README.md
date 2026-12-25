# Lab reference `proftpd-1.3.8c` — ProFTPD 1.3.8c (Debian 13 package)

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal Docker network with no egress; published on 127.0.0.1 through the socat gateway (see lab/README.md).

The second FTP product of the lab, next to `vsftpd-3.0.5`: it has what vsftpd lacks, `mod_copy` (`SITE CPFR`/`CPTO`), `SITE CHGRP`/`UTIME`/`MKDIR`/`RMDIR`/`SYMLINK`, `MLSD`/`MLST`, `MFMT`/`MFF`, directory wildcards and `LIST -R`.

## What runs

- Product: **ProFTPD, Debian packages `proftpd-core=1.3.8.c+dfsg-4+deb13u5` and `proftpd-mod-crypto` (same version)** with `ssl-cert=1.1.3`, built locally from `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` with packages from the Debian snapshot archive `20261123T000000Z` (see `Dockerfile`).
- Configuration: Debian stock `/etc/proftpd/` unchanged, plus `conf.d/rshlab.conf` written by `entrypoint.sh`: `mod_tls` with the persona certificate (`TLSRequired off`), `PassivePorts 18291 18294`, `MasqueradeAddress 127.0.0.1`. `PROFTPD_EXTRA_CONF` (`RSHLAB_PROFTPD_EXTRA_CONF`) adds directives for one-off captures.
- The accounts and files are those of `vsftpd-3.0.5`, so the two products can be compared on the same tree. The tree is writable: a capture changes it, so start from a fresh container (`lab/down.sh`, `lab/up.sh`).

## Instances and ports

| variant | persona | service | address | hostname | host name used by probes | published on 127.0.0.1 |
|---|---|---|---|---|---|---|
| a | northwind | ftp | 10.231.29.10 | nwt-ftp01 | ftp.northwind-trading.example | ftp 18290, passive data 18291-18294 |

Each instance is described in `<variant>/target.yaml` (format: lab/corpus/FORMAT.md §3).

```sh
lab/up.sh proftpd-1.3.8c        # build if needed, start, wait until healthy
lab/down.sh proftpd-1.3.8c      # remove containers, networks and volumes
```

## Credentials (lab only, fictional persona)

- jsmith / `Northwind2026!`, upload / `upload2024`. `anonymous` has no account (refused).

## Captures

The captures made from this reference, and how, are in `crates/rsh-proto-ftp/tests/fixtures/captured-proftpd-1.3.8c/PROVENANCE.md`.

## Assumed, deviations and known gaps

- Runs with `init: true`.
- Each lab client is seen by the server as the gateway address `10.231.29.2`, and the server's reverse lookup of it is the gateway container's name (it appears in `STAT`). A client RST reaches the server as an ordinary close. TCP/IP-level fingerprints observed through 127.0.0.1 are those of Docker's port publishing, not of the server.
- The root filesystem is Docker's overlayfs: a directory the server has changed with `SITE CHMOD`/`MFF` can report one link, and the order `readdir` gives new names is the host filesystem's.
- The lab corpus (`lab/corpus/`) has not been run against this reference.
