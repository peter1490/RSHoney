# Lab reference `babelfish-5.4.0` — Babelfish for PostgreSQL 5.4.0 (TDS)

Real software for the Golden Lab (docs/03-fidelity-engine.md §4) and the reference of
`crates/rsh-proto-tds`. Runs only on an internal Docker network with no egress; published on
127.0.0.1 through the socat gateway (see lab/README.md).

SQL Server is not a lab reference: its images ask for a licence to be accepted. Babelfish
(Apache-2.0 and PostgreSQL licences) is a server of its own that speaks TDS; what it does is
evidence about Babelfish, not about SQL Server.

## What runs

- Product: **Babelfish for PostgreSQL 5.4.0** on **PostgreSQL 17.7**.
- Image: `jonathanpotts/babelfishpg:BABEL_5_4_0__PG_17_7@sha256:ff2777cf3f4b43b7ede0a79504109dffe603face6f467cf82c8b218d899ea861`,
  a public community image, linux/amd64 only. Its Dockerfile
  (github.com/jonathanpotts/docker-babelfishpg, MIT) builds the official release tarball of the
  Babelfish project.
- Configuration: the image's own `/start.sh` with a lab password (single-db mode).
  `lab-start.sh` changes only its last line, to leave a health marker and, in the TLS variants,
  to add `ssl=on` with the persona certificate.

## Instances and ports

| service | persona | address | hostname | TLS | published on 127.0.0.1 |
|---|---|---|---|---|---|
| sql (variant a) | northwind | 10.231.26.10:1433 | nwt-sql01 | none (image default) | mssql 18260 |
| sql-tls | northwind | 10.231.26.11:1433 | nwt-sql02 | offered | internal only |
| sql-tls-required | northwind | 10.231.26.12:1433 | nwt-sql03 | required | internal only |

Variant a is described in `a/target.yaml` (format: lab/corpus/FORMAT.md §3).

```sh
lab/up.sh babelfish-5.4.0        # certificate, start, wait until healthy
lab/down.sh babelfish-5.4.0      # remove containers, networks and volumes
```

## Credentials (lab only, fictional persona)

- `babelfish_user` / `LabTds-2026`, database `babelfish_db` on the PostgreSQL side.
- The capture makes the TDS database `northwind` and the table `dbo.shipments`.

## Capturing

```sh
lab/refs/babelfish-5.4.0/capture/run.sh [OUT_DIR]     # default lab/out/babelfish-5.4.0
```

Starts the stack fresh, runs `capture/probe.py` (scripted conversations: pre-login and
encryption modes, login, session statements and catalog queries, views, system procedures,
words as statements, procedure names in every form, catalog procedures by RPC,
`SERVERPROPERTY`, RPC, transactions and save points, refused calls and resets, edges of
names and values, attention, malformed input, stages, recovery, limits, MARS, TLS, timeouts,
and sweeps that ask about every name and word of `capture/names.py`) and `capture/clients.py` (unmodified FreeTDS, python-tds, impacket, nmap
and go-sqlcmd through the recording relay `capture/relay.py`), runs nmap 7.98 from its own
image against a recording relay (`capture/nmap_modern.py`), records the versions and stops
the stack. Last, the group `conditions` asks every recorded request again, alone on a
connection of its own, in each of `master`, `northwind`, `tempdb` and `msdb` and, in the
database it was recorded in, by TDS 7.1, 7.2, 7.3A and 7.3B (the version passes ask the
second instance, `sql-tls`, at the same time; `PROBE_SECOND` names another). It took 50
minutes on a loaded host. It builds the client image (`client/Dockerfile`, pinned Debian snapshot) and, when
the host has a Go toolchain, `go-sqlcmd` v1.11.0 into `lab/out/cache`; building it and
pulling the nmap image need network access, capturing does not. A single group of `probe.py`
can be run by naming it after the output directory, against a stack started with `lab/up.sh`.
`PROBE_PLAIN=sql-tls` in the client's environment asks the second instance of the same image
instead (seed it first: `probe.py <out> seed <groups>`), which leaves the first one's
sessions alone while a long group runs against it.

`capture/compile.py <fixture dir>` turns a capture into the persona's recorded answers; see
`crates/rsh-proto-tds/tests/fixtures/captured-babelfish-5.4.0/PROVENANCE.md`.

## Probe sets

None: `lab/corpus/` has no TDS set yet.

## Observed on this reference (2026-12-23 and 2026-12-24, x86_64)

- The pre-login answer carries the client's options in the client's order.
- Login errors are 18456, 911 and, for Windows authentication, 33557097
  (`invalid authentication method "GSSAPI"`).
- A connection that has not logged in is closed after 60 s; a logged-in one was still open
  after 75 s.
- TLS 1.2 is accepted, TLS 1.3 refused.
- nmap 7.95's `ms-sql-info`, `ms-sql-ntlm-info` and `ms-sql-empty-password` scripts end in a
  script error. That is a fault of the client, not of the server: run with `-d`, `ms-sql-info`
  stops in nmap's own `mssql.lua` (line 3356), also against a stub that only answers the
  pre-login.
- nmap 7.98 (`instrumentisto/nmap@sha256:96f6ed194519b62421a1a1c57809e65a7f94d2aa1c8c25676f247e5e148c0827`)
  runs: `ms-sql-info` reports "Microsoft SQL Server 2014 RTM", 12.00.2000.00, and
  `ms-sql-ntlm-info` prints nothing.
- Inside a transaction, a procedure call refused before anything runs (unknown handle,
  database or schema, empty name) leaves it open; after a call whose parameters or procedure
  number the server does not take (8004, 8009, 16901 to 16903) the next request finds the
  connection closed.
- A connection reset forgets prepared handles; numbering starts at 1 again.
- A transaction or save point name of more than 64 bytes is refused; after any
  transaction-manager request but a begin the connection is then closed on the next request.
