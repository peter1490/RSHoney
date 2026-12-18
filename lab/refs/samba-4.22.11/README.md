# Lab reference `samba-4.22.11` — Samba 4.22.11 smbd (Debian 13 package)

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal Docker network with no egress; published on 127.0.0.1 through the socat gateway (see lab/README.md).

## What runs

- Product: **Samba smbd, Debian package `samba=2:4.22.11+dfsg-0+deb13u1`**, built locally from `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` with packages from the Debian snapshot archive `20261123T000000Z` (see `Dockerfile`).
- Configuration: Debian stock `smb.conf` plus `workgroup = NORTHWIND`, `netbios name = NWT-FS01` and two shares: `[public]` (guest, read only) and `[finance]` (`valid users = @finance`). Files have fixed times (2026-03-02 08:15 UTC).
- Only smbd runs (`smbd --foreground --no-process-group --debug-stdout`); nmbd (UDP 137/138) does not.

## Instances and ports

| variant | persona | service | address | hostname | host name used by probes | published on 127.0.0.1 |
|---|---|---|---|---|---|---|
| a | northwind | smb | 10.231.14.10 | nwt-fs01 | fs01.northwind-trading.example | smb 18190 (445), netbios-ssn 18191 (139) |

Each instance is described in `<variant>/target.yaml` (format: lab/corpus/FORMAT.md §3): services, persona facts, and under `product.deployment` the compose service, network and internal endpoints.

```sh
lab/up.sh samba-4.22.11        # build if needed, start, wait until healthy
lab/down.sh samba-4.22.11      # remove containers, networks and volumes
```

## Credentials (lab only, fictional persona)

- jsmith / `Northwind2026!` (member of finance), mlopez / `Welcome123`; guest access to [public].

## Probe sets

`lab/corpus/`: none yet (see gaps); nmap's SMBProgNeg probe is part of every nmap.yaml.

## Verified against this reference

Checked on 2026-12-14/15 on Docker Desktop (arm64), through the gateway unless stated.

- SMB2 NEGOTIATE answered with dialect 0x0302; server string `Samba 4.22.11-Debian-4.22.11+dfsg-0+deb13u1`; NetBIOS name NWT-FS01.

## Assumed, deviations and known gaps

- No `smb` probe set exists yet: SMB negotiation, session setup (NTLMSSP) and tree connects need binary builders that were out of scope for this pass.
- UDP (NetBIOS name service) is not published by the TCP gateway.
- Each lab client is seen by the server as the gateway address `10.231.N.2`, not as itself; a client RST reaches the server as an ordinary close. TCP/IP-level fingerprints observed through 127.0.0.1 are those of Docker Desktop's port publishing, not of the server.
- Server logs go to the container output (`docker compose logs`, or `lab/up.sh` prints them on failure).
