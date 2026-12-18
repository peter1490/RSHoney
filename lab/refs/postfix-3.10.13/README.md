# Lab reference `postfix-3.10.13` — Postfix 3.10.13 (Debian 13 package)

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal Docker network with no egress; published on 127.0.0.1 through the socat gateway (see lab/README.md).

## What runs

- Product: **Postfix, Debian package `postfix=3.10.13-0+deb13u1`** (with `ssl-cert=1.1.3`, which the Debian postinst needs to enable TLS), built locally from `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` with packages from the Debian snapshot archive `20261123T000000Z` (see `Dockerfile`).
- Configuration: debconf "Internet Site"; at start `entrypoint.sh` sets `myhostname`, `mydestination`, the persona certificate, `inet_protocols = ipv4` and `maillog_file = /dev/stdout`; all services run without chroot (`postconf -F '*/*/chroot = n'`), as containers usually do. No SASL.

## Instances and ports

| variant | persona | service | address | hostname | host name used by probes | published on 127.0.0.1 |
|---|---|---|---|---|---|---|
| a | northwind | mail | 10.231.8.10 | mail | mail.northwind-trading.example | smtp 18130 |

Each instance is described in `<variant>/target.yaml` (format: lab/corpus/FORMAT.md §3): services, persona facts, and under `product.deployment` the compose service, network and internal endpoints.

```sh
lab/up.sh postfix-3.10.13        # build if needed, start, wait until healthy
lab/down.sh postfix-3.10.13      # remove containers, networks and volumes
```

## Credentials (lab only, fictional persona)

- Local mailboxes jsmith and mlopez (no SMTP AUTH; SASL is not configured). Aliases in /etc/aliases.

## Probe sets

`lab/corpus/`: smtp.

## Verified against this reference

Checked on 2026-12-14/15 on Docker Desktop (arm64), through the gateway unless stated.

- Greeting `220 mail.northwind-trading.example ESMTP Postfix (Debian)`; EHLO lists PIPELINING, SIZE 10240000, VRFY, ETRN, STARTTLS, ENHANCEDSTATUSCODES, 8BITMIME, DSN, ...; `VRFY jsmith` -> `252 2.0.0 jsmith`; relay to a foreign domain -> `454 4.7.1 <victim@example.com>: Relay access denied`; AUTH -> `503 5.5.1 Error: authentication not enabled`; STARTTLS -> TLS 1.3 with the persona certificate.
- Talking before the greeting -> `554 5.5.0 Error: SMTP protocol synchronization` and disconnect.
- Corpus smoke run: smtp 89/89 probes answered.

## Assumed, deviations and known gaps

- Outbound delivery always defers (no egress); accepted test messages stay in the queue until `lab/down.sh` removes the container.
- Each lab client is seen by the server as the gateway address `10.231.N.2`, not as itself; a client RST reaches the server as an ordinary close. TCP/IP-level fingerprints observed through 127.0.0.1 are those of Docker Desktop's port publishing, not of the server.
- Server logs go to the container output (`docker compose logs`, or `lab/up.sh` prints them on failure).
