# Lab reference `postgres-18.7` — PostgreSQL 18.7

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal Docker network with no egress; published on 127.0.0.1 through the socat gateway (see lab/README.md).

## What runs

- Product: **PostgreSQL 18.7**, official image `postgres:18.7-alpine3.25@sha256:160c9d77c84f677c94b26bd4756374f9e5a482a2d225b727776e4d8ad864bf58`.
- Configuration: image defaults (listen on all addresses, `host all all all scram-sha-256`, `ssl = off`); `initdb/10-northwind.sql` creates role `reporting` and table `shipments` in database `northwind`.

## Instances and ports

| variant | persona | service | address | hostname | host name used by probes | published on 127.0.0.1 |
|---|---|---|---|---|---|---|
| a | northwind | db | 10.231.11.10 | nwt-db02 | db02.northwind-trading.example | postgres 18160 |

Each instance is described in `<variant>/target.yaml` (format: lab/corpus/FORMAT.md §3): services, persona facts, and under `product.deployment` the compose service, network and internal endpoints.

```sh
lab/up.sh postgres-18.7        # build if needed, start, wait until healthy
lab/down.sh postgres-18.7      # remove containers, networks and volumes
```

## Credentials (lab only, fictional persona)

- postgres / `LabPg-2026`; role reporting (no login password set).

## Probe sets

`lab/corpus/`: postgres.

## Verified against this reference

Checked on 2026-12-14/15 on Docker Desktop (arm64), through the gateway unless stated.

- SSLRequest and GSSENCRequest -> `N`; StartupMessage -> AuthenticationSASL `SCRAM-SHA-256`; SCRAM first step returns salt and `i=4096`; protocol 3.9 -> NegotiateProtocolVersion (3.2); missing user -> `FATAL 28000 no PostgreSQL user name specified in startup packet`; wrong proof -> `08P01 invalid SCRAM response`.
- Version string `PostgreSQL 18.7 on aarch64-unknown-linux-musl ...`.
- Corpus smoke run: 58 probes run, 25 answered; PostgreSQL closes silently on invalid startup packets, cancel requests, direct TLS and every nmap probe (observed).

## Assumed, deviations and known gaps

- `ssl = off` is the image default; a PostgreSQL with TLS would answer `S` to SSLRequest. A TLS variant is a follow-up if decoys need it.
- Each lab client is seen by the server as the gateway address `10.231.N.2`, not as itself; a client RST reaches the server as an ordinary close. TCP/IP-level fingerprints observed through 127.0.0.1 are those of Docker Desktop's port publishing, not of the server.
- Server logs go to the container output (`docker compose logs`, or `lab/up.sh` prints them on failure).
