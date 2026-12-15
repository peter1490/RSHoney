# Lab reference `openldap-2.6.10` — OpenLDAP 2.6.10 slapd (Debian 13 package)

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal Docker network with no egress; published on 127.0.0.1 through the socat gateway (see lab/README.md).

## What runs

- Product: **OpenLDAP slapd, Debian packages `slapd=2.6.10+dfsg-1`, `ldap-utils=2.6.10+dfsg-1`**, built locally from `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` with packages from the Debian snapshot archive `20261123T000000Z` (see `Dockerfile`). slapd is linked against OpenSSL.
- Configuration: debconf with domain `northwind-trading.example`, organisation of the persona; stock Debian cn=config and ACLs; `tls.ldif` adds the persona certificate; `seed.ldif.in` adds ou=people, ou=groups, ou=services, users and groups (passwords hashed with slappasswd at build time).
- slapd listens on `ldap:/// ldaps:/// ldapi:///` (`entrypoint.sh`).

## Instances and ports

| variant | persona | service | address | hostname | host name used by probes | published on 127.0.0.1 |
|---|---|---|---|---|---|---|
| a | northwind | ldap | 10.231.13.10 | nwt-ldap01 | ldap.northwind-trading.example | ldap 18180 (StartTLS), ldaps 18181 |

Each instance is described in `<variant>/target.yaml` (format: lab/corpus/FORMAT.md §3): services, persona facts, and under `product.deployment` the compose service, network and internal endpoints.

```sh
lab/up.sh openldap-2.6.10        # build if needed, start, wait until healthy
lab/down.sh openldap-2.6.10      # remove containers, networks and volumes
```

## Credentials (lab only, fictional persona)

- Directory admin `cn=admin,dc=northwind-trading,dc=example` / `LabAdmin-2026` (olcRootDN; no entry in the DIT). uid=jsmith `Northwind2026!`, uid=mlopez `Welcome123`, uid=dpatel `P@ssw0rd-IT` (ou=people); uid=svc-backup `backup-2019` (ou=services).

## Probe sets

`lab/corpus/`: ldap.

## Verified against this reference

Checked on 2026-12-14/15 on Docker Desktop (arm64), through the gateway unless stated.

- Root DSE with namingContexts `dc=northwind-trading,dc=example` and `configContext cn=config`; anonymous subtree read (10 entries, no userPassword); StartTLS and LDAPS with the persona certificate; wrong password -> resultCode 49; LDAPv2 bind -> protocolError "historical protocol version requested, use LDAPv3 instead".
- Corpus smoke run: ldap 72 probes run, 37 answered; the others are nmap probes and malformed BER that slapd answers by closing the connection (observed).

## Assumed, deviations and known gaps

- The SSHA salts of the seeded passwords change on every image build; rebuilds change those hashes.
- Each lab client is seen by the server as the gateway address `10.231.N.2`, not as itself; a client RST reaches the server as an ordinary close. TCP/IP-level fingerprints observed through 127.0.0.1 are those of Docker Desktop's port publishing, not of the server.
- Server logs go to the container output (`docker compose logs`, or `lab/up.sh` prints them on failure).
