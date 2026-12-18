# Lab reference `httpd-2.4.65` — Apache httpd 2.4.65 (previous release line used here)

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal Docker network with no egress; published on 127.0.0.1 through the socat gateway (see lab/README.md).

## What runs

- Product: **Apache httpd 2.4.65 (previous release line used here)**, official image `httpd:2.4.65-alpine@sha256:07b2fabb7029a0b8aeb2e0fd02651c28fe22c21c5b5a59d6ff5b022791fcd89e`.
- `Server` header observed: `Apache/2.4.65 (Unix) OpenSSL/3.5.4`.
- TLS library: OpenSSL 3.5.4 (mod_ssl), Alpine.
- Configuration: same edits as httpd-2.4.72 (see the header of `conf/httpd.conf`).

## Instances and ports

| variant | persona | service | address | hostname | host name used by probes | published on 127.0.0.1 |
|---|---|---|---|---|---|---|
| a | northwind | web-a | 10.231.4.10 | nwt-web02 | www.northwind-trading.example | http 18060, https 18061 |
| b | kestrel | web-b | 10.231.4.11 | lnx-prod-web-9 | portal.kestrel.test | http 18070, https 18071 |

Each instance is described in `<variant>/target.yaml` (format: lab/corpus/FORMAT.md §3): services, persona facts, and under `product.deployment` the compose service, network and internal endpoints.

```sh
lab/up.sh httpd-2.4.65        # build if needed, start, wait until healthy
lab/down.sh httpd-2.4.65      # remove containers, networks and volumes
```

## Credentials (lab only, fictional persona)

- None (static site).

## Probe sets

`lab/corpus/`: http-core, http-malformed, http-class.

## Verified against this reference

Checked on 2026-12-14/15 on Docker Desktop (arm64), through the gateway unless stated.

- HTTP and HTTPS answer with `Server: Apache/2.4.65 (Unix) OpenSSL/3.5.4` and the persona content.

## Assumed, deviations and known gaps

- Each lab client is seen by the server as the gateway address `10.231.N.2`, not as itself; a client RST reaches the server as an ordinary close. TCP/IP-level fingerprints observed through 127.0.0.1 are those of Docker Desktop's port publishing, not of the server.
- Server logs go to the container output (`docker compose logs`, or `lab/up.sh` prints them on failure).
