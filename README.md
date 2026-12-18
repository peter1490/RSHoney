# RSHoney

A high-fidelity honeypot platform for a security team. Decoys answer like real production
systems, and everything an attacker does on them reaches a back office built for SOC work.

Two rules drive every decision (the full plan is in [`docs/`](docs/README.md)):

| | Rule | How it is enforced |
|---|---|---|
| **R1** | A decoy's responses are exact to the real system | Nothing an attacker can observe is written from memory. Engines are mechanisms; every banner, ordering, text, code, timing and limit comes from a persona or a profile compiled from captures of the real product at a pinned build, and a fidelity gate compares the result with the reference |
| **R2** | The back office gives a security team the full value of what the decoys capture | One event model for every packet, request, credential, file and keystroke; attribution, search, replay, alerting, feeds and exports; API first, with a console, a command line and a read-only MCP server on the same contract |

## Status

Development build, not deployed anywhere. Everything binds to loopback in development.

| Area | State |
|---|---|
| Protocol engines | 17 services attached to the farm: HTTP (1.x and 2, with TLS), SSH, Telnet, FTP, SMTP, IMAP, POP3, SMB, RDP, LDAP, Kerberos, MySQL, PostgreSQL, TDS, Redis, IKE, SNMP. Each is tested with unit, integration and property tests on hostile input |
| Verified against a real system | **nginx 1.30.9 and 1.28.3**: byte-exact on the 157 plain-TCP probes of the core HTTP set, with a statistical timing gate ([results](profiles/README.md)). **vsftpd 3.0.5**: byte-exact on 73 lab probes, 57 scripted conversations, curl and Python `ftplib`. **MySQL 8.4.13**: 48 of 50 lab probes byte-exact (the per-installation key differs by nature), Oracle's client 18 of 19 actions. **Redis 8.12.2**: 75 of 85 lab probes byte-exact, every difference explained (no replication emulation yet). For these three, timing is not yet comparable and each crate's README lists what is still assumed. In progress: Apache httpd, WordPress, OpenSSH, Postfix, PostgreSQL, OpenLDAP, Samba, and TLS for all of them |
| Not verified | Every other persona in the tree is marked `illustrative-*` and `UNVERIFIED`. Commercial and Windows products (IIS, Exchange, FortiGate, SQL Server, Windows SMB and RDP) need licensed reference systems that the lab does not have yet |
| Farm | Desired state from the API, listeners, session pipeline, replica and twin hand-over, kill switches, tunnel front end for edge sensors, default-deny egress |
| Data pipeline | Farm → NATS JetStream → workers → ClickHouse, PostgreSQL and S3 → API. Proven end to end on real back ends by an integration test |
| Back office | REST API ([contract](schemas/openapi.json)), console, `rsh` command line, MCP server |
| End to end | `deploy/dev/demo`: the stack, API, pipeline and farm on loopback with seven decoy services, a scripted attack and 26 checks through the API ([how to run](deploy/dev/README.md)) |
| Deployment | Development stack in `deploy/dev`. Container images, Kubernetes, OpenTofu and Ansible material in `deploy/` is written and linted, not yet run against real infrastructure |

## Layout

| Path | Content |
|---|---|
| [`docs/`](docs/README.md) | The plan: requirements, architecture, fidelity engine, system catalogue, back office, data pipeline, safety and legal, roadmap |
| `crates/rsh-base`, `rsh-core` | Shared types: connection info, I/O and environment traits, captured credentials, the event model |
| `crates/rsh-http`, `rsh-http2`, `rsh-tls`, `rsh-netstack`, `rsh-proto-*` | Protocol engines. Stream engines expose `serve_connection`; datagram engines are sans-IO state machines. None of them binds a socket |
| `crates/rsh-profile`, `rsh-script`, `rsh-handler-sdk`, [`handlers/`](handlers/README.md) | Profile bundle format, the Replica runtime and sandboxed WebAssembly handlers |
| `crates/rsh-lab`, [`lab/`](lab/README.md), [`profiles/`](profiles/README.md) | Golden Lab: reference systems at pinned builds, probe sets, capture, variability analysis, differ, profile compiler, fidelity gate, and the compiled profiles |
| `crates/rsh-twin`, `rsh-fakenet`, `rsh-vfs`, `rsh-clishell`, `rsh-world` | Disposable twins of real software, the fake internet, virtual filesystems and shells, the fictional organisation behind a persona |
| `crates/rsh-farm`, `rsh-edge`, `rsh-recorder`, `rsh-bus` | The farm node that is the decoys, the edge sensor and tunnel hub, session recording, event transport |
| `crates/rsh-workers`, `rsh-store`, `rsh-enrich`, `rsh-fingerprint`, `rsh-attrib`, `rsh-novelty`, `rsh-cluster`, `rsh-credintel`, `rsh-malware`, `rsh-honeytoken`, `rsh-alert`, `rsh-publish` | The pipeline and the intelligence built on it |
| `crates/rsh-api`, `rsh-cli`, `rsh-mcp`, [`console/`](console/README.md), `schemas/` | Back office and its contract |
| [`deploy/`](deploy/README.md) | Development stack, images, Kubernetes, OpenTofu, Ansible, zone policy, runbooks |

Each crate has a `README.md` with its public API, its persona or descriptor reference, what is
verified against a real system and what is not, and its known gaps.

## Working on it

Requirements: Rust through `rustup` (the toolchain is pinned in `rust-toolchain.toml`), Docker
with Compose v2, Node.js for the console. [`just`](https://just.systems) runs the recipes of the
`justfile`; each recipe is a short shell script that can also be read and run by hand.

```sh
just test rsh-http                # one crate: tests run inside crates/rsh-http
just lint rsh-http                # clippy, warnings denied
just dev-up                       # NATS, ClickHouse, PostgreSQL, S3 and OIDC on loopback
just run rsh-api                  # a binary against the development stack
just demo-e2e                     # whole platform on loopback: attack the decoys, check the API
just console-ci                   # console: types, lint, tests, build
lab/up.sh nginx-1.30.9            # start one reference system of the Golden Lab
```

Contribution rules, including the design rules every engine follows (evidence not memory,
hostile input, never act on attacker input on the host), are in [`CLAUDE.md`](CLAUDE.md).

## Safety

A honeypot is software that invites attack. Read [`docs/07-security-safety-legal.md`](docs/07-security-safety-legal.md)
before exposing anything: decoys must sit in a zone with no route to production networks,
egress is denied by default, twins reach only the fake internet, and credentials captured from
attackers are sensitive data with their own access rules. Do not expose a development build to
the internet.
