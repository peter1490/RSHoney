# Lab reference `vsftpd-3.0.5` — vsftpd 3.0.5 (Debian 13 package)

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal Docker network with no egress; published on 127.0.0.1 through the socat gateway (see lab/README.md).

## What runs

- Product: **vsftpd, Debian package `vsftpd=3.0.5-0.2`** (with `ssl-cert=1.1.3`), built locally from `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` with packages from the Debian snapshot archive `20261123T000000Z` (see `Dockerfile`).
- Configuration: Debian stock `/etc/vsftpd.conf` (kept as `vsftpd.conf.debian`) with the edits made by `entrypoint.sh`: `listen=YES`, `listen_ipv6=NO`, `ssl_enable=YES` with the persona certificate, passive ports 18141-18144 announced as 127.0.0.1, `isolate=NO`, `isolate_network=NO`, `seccomp_sandbox=NO` (containers cannot create the namespaces vsftpd wants).

## Instances and ports

| variant | persona | service | address | hostname | host name used by probes | published on 127.0.0.1 |
|---|---|---|---|---|---|---|
| a | northwind | ftp | 10.231.9.10 | nwt-ftp01 | ftp.northwind-trading.example | ftp 18140, passive data 18141-18144 |

Each instance is described in `<variant>/target.yaml` (format: lab/corpus/FORMAT.md §3): services, persona facts, and under `product.deployment` the compose service, network and internal endpoints.

```sh
lab/up.sh vsftpd-3.0.5        # build if needed, start, wait until healthy
lab/down.sh vsftpd-3.0.5      # remove containers, networks and volumes
```

## Credentials (lab only, fictional persona)

- jsmith / `Northwind2026!`, upload / `upload2024`. Anonymous login disabled (Debian default).

## Probe sets

`lab/corpus/`: ftp.

## Verified against this reference

Checked on 2026-12-14/15 on Docker Desktop (arm64), through the gateway unless stated.

- Banner `220 (vsFTPd 3.0.5)`; FEAT does not list AUTH TLS, but `AUTH TLS` answers `234 Proceed with negotiation.`; failed login `530 Login incorrect.`; passive LIST works through the gateway.
- After three failed logins on one connection the server closes it (max_login_fails).
- Corpus smoke run: ftp 72/72 probes answered.

## Assumed, deviations and known gaps

- Runs with `init: true`: as PID 1, vsftpd crashed (SIGSEGV) after an FTPS session ended with a TLS error; with an init process the session child dies as on a normal host and the listener survives.
- The isolate/seccomp settings above differ from a bare-metal Debian install; they do not change protocol responses that were checked, but this is assumed for the rest.
- Each lab client is seen by the server as the gateway address `10.231.N.2`, not as itself; a client RST reaches the server as an ordinary close. TCP/IP-level fingerprints observed through 127.0.0.1 are those of Docker Desktop's port publishing, not of the server.
- Server logs go to the container output (`docker compose logs`, or `lab/up.sh` prints them on failure).
