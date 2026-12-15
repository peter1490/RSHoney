# Lab reference `redis-8.12.2` — Redis 8.12.2

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal Docker network with no egress; published on 127.0.0.1 through the socat gateway (see lab/README.md).

## What runs

- Product: **Redis 8.12.2**, official image `redis:8.12.2-alpine@sha256:7c001f908c1ff6b7cb87fabf75dce17abea4de0f4a4a1e26d94a43a7c2a4ddb2`.
- Configuration: the image's default command, no configuration file, no password (protected mode is off in the official image build), as typically exposed. A one-shot `seed` service writes persona keys (strings, a hash, a list, a set).

## Instances and ports

| variant | persona | service | address | hostname | host name used by probes | published on 127.0.0.1 |
|---|---|---|---|---|---|---|
| a | northwind | cache | 10.231.12.10 | nwt-cache01 | cache01.northwind-trading.example | redis 18170 |

Each instance is described in `<variant>/target.yaml` (format: lab/corpus/FORMAT.md §3): services, persona facts, and under `product.deployment` the compose service, network and internal endpoints.

```sh
lab/up.sh redis-8.12.2        # build if needed, start, wait until healthy
lab/down.sh redis-8.12.2      # remove containers, networks and volumes
```

## Credentials (lab only, fictional persona)

- None (no password, default user).

## Probe sets

`lab/corpus/`: redis.

## Verified against this reference

Checked on 2026-12-14/15 on Docker Desktop (arm64), through the gateway unless stated.

- PONG; `redis_version:8.12.2`; HELLO 3 map (server, version, proto, id, mode standalone, role master, modules); exact error texts for AUTH without password, unknown command, disabled DEBUG.
- HTTP requests on the port are dropped without a reply (Redis's cross-protocol guard).
- Corpus smoke run: 85 probes run, 58 answered (the rest: nmap probes and inputs Redis ignores or drops).

## Assumed, deviations and known gaps

- `INFO` reports `os:Linux 7.0.14-linuxkit aarch64`: the Docker Desktop VM kernel, a lab artefact that a decoy must replace with a persona-plausible kernel.
- Each lab client is seen by the server as the gateway address `10.231.N.2`, not as itself; a client RST reaches the server as an ordinary close. TCP/IP-level fingerprints observed through 127.0.0.1 are those of Docker Desktop's port publishing, not of the server.
- Server logs go to the container output (`docker compose logs`, or `lab/up.sh` prints them on failure).
