# Lab reference `nginx-1.30.9` — nginx 1.30.9 (stable branch)

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal Docker network with no egress; published on 127.0.0.1 through the socat gateway (see lab/README.md).

## What runs

- Product: **nginx 1.30.9 (stable branch)**, official image `nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce`.
- `Server` header observed: `nginx/1.30.9`.
- TLS library: OpenSSL 3.5.10 at run time (nginx -V: built with 3.5.9), Alpine 3.24.4.
- Configuration: image `nginx.conf` unchanged; `conf/default.conf.template` adds one HTTP and one HTTPS server (`http2 on`), `server_name` from the environment, `autoindex on` for `/downloads/`; content and certificate of the persona.

## Instances and ports

| variant | persona | service | address | hostname | host name used by probes | published on 127.0.0.1 |
|---|---|---|---|---|---|---|
| a | northwind | web-a | 10.231.1.10 | nwt-web01 | www.northwind-trading.example | http 18000, https 18001 |
| b | kestrel | web-b | 10.231.1.11 | lnx-prod-web-7 | portal.kestrel.test | http 18010, https 18011 |

Each instance is described in `<variant>/target.yaml` (format: lab/corpus/FORMAT.md §3): services, persona facts, and under `product.deployment` the compose service, network and internal endpoints.

```sh
lab/up.sh nginx-1.30.9        # build if needed, start, wait until healthy
lab/down.sh nginx-1.30.9      # remove containers, networks and volumes
```

## Credentials (lab only, fictional persona)

- None (static site).

## Probe sets

`lab/corpus/`: http-core, http-malformed, http-class.

## Verified against this reference

Checked on 2026-12-14/15 on Docker Desktop (arm64), through the gateway unless stated.

- GET / and static files: 200, `Server: nginx/1.30.9`, ETag and Last-Modified fixed by the stamped content times (stable across bring-ups).
- HTTPS with the persona certificate, ALPN h2 and http/1.1 (nmap tls-alpn).
- Directory listing of /downloads/ with the fixed modification times; missing Host: 400.
- No egress from the lab network (connect and DNS fail).
- Tools: `nmap -sV -sC` reports `nginx 1.30.9` on 80 and 443 with the persona certificate; WhatWeb `nginx[1.30.9]`; nuclei default profile (2,581 templates): 11 info/low results (nginx-version, tech-detect, waf-detect `nginxgeneric`, tls-version 1.2/1.3, ssl-issuer, ssl-dns-names, self-signed-ssl).

## Assumed, deviations and known gaps

- Each lab client is seen by the server as the gateway address `10.231.N.2`, not as itself; a client RST reaches the server as an ordinary close. TCP/IP-level fingerprints observed through 127.0.0.1 are those of Docker Desktop's port publishing, not of the server.
- Server logs go to the container output (`docker compose logs`, or `lab/up.sh` prints them on failure).
