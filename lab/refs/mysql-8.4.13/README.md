# Lab reference `mysql-8.4.13` — MySQL Community Server 8.4.13 (LTS)

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal Docker network with no egress; published on 127.0.0.1 through the socat gateway (see lab/README.md).

## What runs

- Product: **MySQL Community Server 8.4.13**, official image `mysql:8.4.13@sha256:32e5836cf9530d670b55a27114f647c7d6bca27efacb87b47f83b41e7362c378` (Oracle Linux 9).
- Configuration: image defaults; `initdb/10-northwind-erp.sql` creates `customers` and `orders` in `northwind_erp`. The server generates its own self-signed TLS certificate and RSA key pair at first start, as a default installation does, so they change on every bring-up.

## Instances and ports

| variant | persona | service | address | hostname | host name used by probes | published on 127.0.0.1 |
|---|---|---|---|---|---|---|
| a | northwind | db | 10.231.10.10 | nwt-db01 | db01.northwind-trading.example | mysql 18150 |

Each instance is described in `<variant>/target.yaml` (format: lab/corpus/FORMAT.md §3): services, persona facts, and under `product.deployment` the compose service, network and internal endpoints.

```sh
lab/up.sh mysql-8.4.13        # build if needed, start, wait until healthy
lab/down.sh mysql-8.4.13      # remove containers, networks and volumes
```

## Credentials (lab only, fictional persona)

- root / `LabRoot-2026`; erp_app / `erp-app-2026` on database `northwind_erp`.

## Probe sets

`lab/corpus/`: mysql.

## Verified against this reference

Checked on 2026-12-14/15 on Docker Desktop (arm64), through the gateway unless stated.

- Greeting: protocol 10, `8.4.13`, auth plugin `caching_sha2_password`; `@@version_comment` `MySQL Community Server - GPL`; hostname nwt-db01.
- Wrong scramble for root or an unknown user -> `0x01 0x04` (perform full authentication), the same for both; empty password -> `Access denied for user 'root'@'10.231.10.2' (using password: NO)` (the address is the gateway).
- Corpus smoke run: mysql 49/49 answered, twice in a row; the host was not blocked (`max_connect_errors` not reached by two runs; longer series untested).

## Assumed, deviations and known gaps

- Image size: 1.1 GB, the largest of the lab.
- Each lab client is seen by the server as the gateway address `10.231.N.2`, not as itself; a client RST reaches the server as an ordinary close. TCP/IP-level fingerprints observed through 127.0.0.1 are those of Docker Desktop's port publishing, not of the server.
- Server logs go to the container output (`docker compose logs`, or `lab/up.sh` prints them on failure).
