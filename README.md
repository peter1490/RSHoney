# RSHoney

A high-fidelity honeypot platform for a security team. Decoys answer like real production
systems, and everything an attacker does on them reaches a back office built for SOC work.

Two rules drive every decision (the full plan is in [`docs/`](docs/README.md)):

| | Rule | How it is enforced |
|---|---|---|
| **R1** | A decoy's responses are exact to the real system | Nothing an attacker can observe is written from memory. Engines are mechanisms; every banner, ordering, text, code, timing and limit comes from a persona or a profile compiled from captures of the real product at a pinned build, and a fidelity gate compares the result with the reference |
| **R2** | The back office gives a security team the full value of what the decoys capture | One event model for every packet, request, credential, file and keystroke; attribution, search, replay, alerting, feeds and exports; API first, with a console, a command line and a read-only MCP server on the same contract |

## Status

Development build of 24 December 2026. Everything binds to loopback in development; read
[Safety](#safety) before exposing a decoy. No performance or load test has been run on this
state of the code, and nothing here has been run on production infrastructure.

| Area | State |
|---|---|
| Protocol engines | 17 services attached to the farm: HTTP (1.x and 2, with TLS), SSH, Telnet, FTP, SMTP, IMAP, POP3, SMB, RDP, LDAP, Kerberos, MySQL, PostgreSQL, TDS, Redis, IKE, SNMP. Each is tested with unit, integration and property tests on hostile input |
| HTTP profiles | Compiled from captures of the real servers and replayed against them, TLS included ([results](profiles/README.md)): **nginx 1.30.9 and 1.28.3**, **Apache httpd 2.4.72**, **WordPress 7.2.0**. Nearly every captured answer is byte-exact (1796 of 1796 for nginx 1.30.9, 1791 of 1796 for Apache, 3158 of 3160 for WordPress). **No profile passes its release gate**: requests nobody captured are often answered differently (35 of 53 held-out requests right for nginx, 26 of 53 for Apache, 7 of 18 for WordPress), one of JARM's ten hellos differs, and timing, scanner tools and honeypot detectors are not measured. A farm that requires the gate refuses these profiles |
| Engines with a captured persona, tested through the farm | Compared with recordings of the real server; the differences that remain are listed in each crate's README: **OpenSSH 10.0p1, Postfix 3.10.13, OpenLDAP 2.6.10, Samba 4.22.11 (SMB), Redis 8.12.2, vsftpd 3.0.5, PostgreSQL 18.7, MySQL 8.4.13** |
| Engines with a captured persona, tested on their own | Compared with recordings in the tests of the engine; the farm's own tests still serve these protocols with illustrative documents: **Dovecot 2.4.1 (IMAP, POP3), MIT Kerberos 1.21.3, xrdp 0.10.1, Babelfish 5.4.0 (TDS), strongSwan 6.0.1 (IKE), Net-SNMP 5.9.4, GNU inetutils telnetd 2.6, BusyBox telnetd 1.37.0, ProFTPD 1.3.8c, MariaDB 11.8 (its protocol extensions only), Samba 4.22.11 (Active Directory, LDAP)**. SNMP, Telnet and TDS still have open review findings, listed under Known gaps in their READMEs |
| Not verified | **Timing** of every service. Every persona named `illustrative-*` is written from memory and marked `UNVERIFIED`. The Tomcat and phpMyAdmin profiles are unfinished. Commercial and Windows products (IIS, Exchange, FortiGate, SQL Server, Windows SMB and RDP) need licensed reference systems that the lab does not have |
| Farm | Desired state from the API, listeners, session pipeline, replica and twin hand-over, kill switches, tunnel front end for edge sensors, default-deny egress |
| Captured passwords | A password an attacker sends is kept in credential events only; other events carry a cut text, and raw objects that still hold it are marked. The packet capture of a session with a credential is served only to a threat-intelligence analyst or administrator with a named, time-limited grant. [What is not covered yet](crates/rsh-farm/README.md) |
| Misses | A web request no route of the profile answers becomes a record that the lab can replay (HTTP only, [limits](crates/rsh-workers/README.md)) |
| Data pipeline | Farm → NATS JetStream → workers → ClickHouse, PostgreSQL and S3 → API. Proven end to end on real back ends by an integration test |
| Retention | Personal data is deleted by class and day across the stores, with legal holds and an audit record ([settings](crates/rsh-api/README.md)). It only reports until `[retention] apply` is set, and every farm node and worker has to be upgraded before that. Personal data is kept 365 days (attempted credentials 90, recordings 30), longer only while a case needs it; the audit log is kept at least 13 months |
| Back office | REST API ([contract](schemas/openapi.json)), console, `rsh` command line, MCP server. The console's tests run on a mock of the contract. On 23 December 2026 two scripts also drove it in a browser against the demo's API: 772 page openings over four roles without an error, and ten analyst flows. Thirteen detail pages had no demo data and were not opened ([scripts](console/README.md)) |
| End to end | `deploy/dev/demo`: the stack, API, pipeline and farm on loopback with seven decoy services and a scripted attack. From empty volumes, all 34 checks pass through the API ([how to run](deploy/dev/README.md)) |
| Deployment | `deploy/compose`: the whole platform on one Docker host for a pilot or a lab, with the farm contained and only signed profiles served. From empty volumes the eight checks of `check.py` pass (sign-in, capture, kill switch, signature, containment …), on Docker Desktop (arm64) only, not yet on a Linux host ([limits](deploy/compose/README.md)). Kubernetes, OpenTofu and Ansible material for the zoned deployment passes [`deploy/validate.sh`](deploy/README.md) on Linux x86_64 (30 checks pass, 1 skipped for want of IPv6); the Ansible roles converge on stand-in containers, and nothing of it has run on real infrastructure |
| CI | GitHub Actions on pull requests, on pushes to `main` and `dev` and once a day: rustfmt, clippy, tests on x86_64 and aarch64, console, dependency audit and licences, SBOM, images. Performance tests are left out |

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
