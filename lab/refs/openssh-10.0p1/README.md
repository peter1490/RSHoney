# Lab reference `openssh-10.0p1` — OpenSSH 10.0p1 (Debian 13 package)

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal Docker network with no egress; published on 127.0.0.1 through the socat gateway (see lab/README.md).

## What runs

- Product: **OpenSSH server, Debian package `openssh-server=1:10.0p1-7+deb13u4`**, built locally from `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` with packages from the Debian snapshot archive `20261123T000000Z` (see `Dockerfile`).
- Identification observed: `SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4` (the package's upstream version string is 10.0p2 although the package version says 10.0p1; recorded as observed).
- Configuration: Debian stock `sshd_config`; host keys (RSA 3072, ECDSA P-256, Ed25519) generated once by `prepare.sh` into `lab/out/keys/northwind/ssh/` and installed at start, so they are stable across bring-ups.

## Instances and ports

| variant | persona | service | address | hostname | host name used by probes | published on 127.0.0.1 |
|---|---|---|---|---|---|---|
| a | northwind | ssh | 10.231.7.10 | nwt-bastion01 | bastion.northwind-trading.example | ssh 18120 |

Each instance is described in `<variant>/target.yaml` (format: lab/corpus/FORMAT.md §3): services, persona facts, and under `product.deployment` the compose service, network and internal endpoints.

```sh
lab/up.sh openssh-10.0p1        # build if needed, start, wait until healthy
lab/down.sh openssh-10.0p1      # remove containers, networks and volumes
```

## Credentials (lab only, fictional persona)

- jsmith / `Northwind2026!`, mlopez / `Welcome123`, deploy / `deploy` (password and publickey authentication enabled, Debian defaults).

## Probe sets

`lab/corpus/`: ssh.

## Verified against this reference

Checked on 2026-12-14/15 on Docker Desktop (arm64), through the gateway unless stated.

- ssh-keyscan returns rsa, ecdsa and ed25519 keys; offered authentication methods publickey,password.
- Corpus smoke run: ssh 59/59 probes answered (server KEXINIT, disconnects for unsupported algorithms and malformed identifications, "Invalid SSH identification string", waits during key exchange).

## Assumed, deviations and known gaps

- **Lab deviation:** `RSHLAB_PENALTY_EXEMPT` (compose.yaml, default `10.231.7.2`, the gateway) writes `PerSourcePenaltyExemptList` into `/etc/ssh/sshd_config.d/10-rshlab-lab.conf`. Without it, OpenSSH's PerSourcePenalties throttles the single source every lab client shares after a few malformed probes, and later probes only receive `Not allowed at this time` (observed). Set it to an empty value to capture the stock penalty behaviour as its own flow. Tool containers connect from other addresses and are not exempt.
- Each lab client is seen by the server as the gateway address `10.231.N.2`, not as itself; a client RST reaches the server as an ordinary close. TCP/IP-level fingerprints observed through 127.0.0.1 are those of Docker Desktop's port publishing, not of the server.
- Server logs go to the container output (`docker compose logs`, or `lab/up.sh` prints them on failure).
