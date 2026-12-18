# Lab reference `nginx-1.28.3` — nginx 1.28.3 (previous stable branch)

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal Docker network with no egress; published on 127.0.0.1 through the socat gateway (see lab/README.md).

## What runs

- Product: **nginx 1.28.3 (previous stable branch)**, official image `nginx:1.28.3-alpine@sha256:a8b39bd9cf0f83869a2162827a0caf6137ddf759d50a171451b335cecc87d236`.
- `Server` header observed: `nginx/1.28.3`.
- TLS library: OpenSSL 3.5.5, Alpine 3.23.3.
- Configuration: same files as nginx-1.30.9 (`conf/default.conf.template`).

## Instances and ports

| variant | persona | service | address | hostname | host name used by probes | published on 127.0.0.1 |
|---|---|---|---|---|---|---|
| a | northwind | web-a | 10.231.2.10 | nwt-web01 | www.northwind-trading.example | http 18020, https 18021 |
| b | kestrel | web-b | 10.231.2.11 | lnx-prod-web-7 | portal.kestrel.test | http 18030, https 18031 |

Each instance is described in `<variant>/target.yaml` (format: lab/corpus/FORMAT.md §3): services, persona facts, and under `product.deployment` the compose service, network and internal endpoints.

```sh
lab/up.sh nginx-1.28.3        # build if needed, start, wait until healthy
lab/down.sh nginx-1.28.3      # remove containers, networks and volumes
```

## Credentials (lab only, fictional persona)

- None (static site).

## Probe sets

`lab/corpus/`: http-core, http-malformed, http-class.

## Verified against this reference

Checked on 2026-12-14/15 on Docker Desktop (arm64), through the gateway unless stated.

- HTTP and HTTPS answer with `Server: nginx/1.28.3` and the persona content.
- Corpus smoke run (lab/tools/run-probes.sh, variant b, slow probes skipped): http-core 174/174 probes answered, http-class 233/233, http-malformed 138/143 (the 5 others are probes nginx legitimately leaves unanswered until the timeout: partial input, NUL bytes, missing last chunk).

## Assumed, deviations and known gaps

- Each lab client is seen by the server as the gateway address `10.231.N.2`, not as itself; a client RST reaches the server as an ordinary close. TCP/IP-level fingerprints observed through 127.0.0.1 are those of Docker Desktop's port publishing, not of the server.
- Server logs go to the container output (`docker compose logs`, or `lab/up.sh` prints them on failure).
