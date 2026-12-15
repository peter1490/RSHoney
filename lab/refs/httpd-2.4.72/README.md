# Lab reference `httpd-2.4.72` — Apache httpd 2.4.72 (current release)

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal Docker network with no egress; published on 127.0.0.1 through the socat gateway (see lab/README.md).

## What runs

- Product: **Apache httpd 2.4.72 (current release)**, official image `httpd:2.4.72-alpine@sha256:d56f7c9ec6781bb0b96170115dab2dc88bebfa6e24122594622af19877fc3175`.
- `Server` header observed: `Apache/2.4.72 (Unix) OpenSSL/3.5.10`.
- TLS library: OpenSSL 3.5.10 (mod_ssl), Alpine.
- Configuration: the image's stock `httpd.conf` with the edits listed at the top of `conf/httpd.conf` (mod_ssl and socache_shmcb loaded, `ServerName`/`ServerAdmin` from the environment, `Include conf/extra/httpd-ssl.conf`, `ServerSignature On`); `conf/extra/httpd-ssl.conf` points to the persona certificate.

## Instances and ports

| variant | persona | service | address | hostname | host name used by probes | published on 127.0.0.1 |
|---|---|---|---|---|---|---|
| a | northwind | web-a | 10.231.3.10 | nwt-web02 | www.northwind-trading.example | http 18040, https 18041 |
| b | kestrel | web-b | 10.231.3.11 | lnx-prod-web-9 | portal.kestrel.test | http 18050, https 18051 |

Each instance is described in `<variant>/target.yaml` (format: lab/corpus/FORMAT.md §3): services, persona facts, and under `product.deployment` the compose service, network and internal endpoints.

```sh
lab/up.sh httpd-2.4.72        # build if needed, start, wait until healthy
lab/down.sh httpd-2.4.72      # remove containers, networks and volumes
```

## Credentials (lab only, fictional persona)

- None (static site).

## Probe sets

`lab/corpus/`: http-core, http-malformed, http-class.

## Verified against this reference

Checked on 2026-12-14/15 on Docker Desktop (arm64), through the gateway unless stated.

- `Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10`; error pages carry the server signature with the requested host and port; `/docs` redirects with 301.
- Corpus smoke run (variant a, slow probes skipped): http-core 173/174 answered (tls-garbage: closed without answer), http-class 233/233, http-malformed 119/143 (Apache waits silently on most binary nmap probes until the client gives up).
- Slow probes: partial headers and a 25 s pause in headers or body get `408 Request Timeout` after about 20 s (mod_reqtimeout defaults); a silent connection is closed after about 52 s without a response.

## Assumed, deviations and known gaps

- Each lab client is seen by the server as the gateway address `10.231.N.2`, not as itself; a client RST reaches the server as an ordinary close. TCP/IP-level fingerprints observed through 127.0.0.1 are those of Docker Desktop's port publishing, not of the server.
- Server logs go to the container output (`docker compose logs`, or `lab/up.sh` prints them on failure).
