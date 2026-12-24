# Lab reference: net-snmp 5.9.4 (snmpd, Debian 13)

`snmpd` 5.9.4+dfsg-2+deb13u1 as Debian 13 packages it (snapshot 20261123T000000Z), with the
package's own `snmpd.conf`, a listener on every address over UDP and TCP, and the lab's
communities and users. Captured for `rsh-proto-snmp`; the fixtures and what they rest on are
in `crates/rsh-proto-snmp/tests/fixtures/captured-net-snmp-5.9.4/PROVENANCE.md`.

```sh
lab/up.sh net-snmp-5.9.4        # TCP on 127.0.0.1:18230
lab/down.sh net-snmp-5.9.4
```

The lab gateway forwards TCP only. UDP clients run in a container on the lab network
`rshlab-net-snmp-5-9-4_lab` and ask `10.231.23.10:161`.

## Access (lab only, fictional)

| Kind | Name | Secret or protocols | Access |
|---|---|---|---|
| community (stock) | `public` | | read, `system` and `hrSystem` only |
| community | `monitor` | | read, everything |
| community | `private` | | read and write, everything |
| v3 user | `noauthuser` | noAuthNoPriv | read |
| v3 user | `shauser` | SHA `Northwind-auth-2026`, AES `Northwind-priv-2026` | read, authNoPriv or above |
| v3 user | `sha256user` | SHA-256 `Northwind-auth-256`, AES-256 `Northwind-priv-256` | read, authPriv |
| v3 user | `rwuser` | SHA `Northwind-rw-auth`, AES `Northwind-rw-priv` | read and write, authPriv |

## Capture

| File | What it does |
|---|---|
| `capture/run.sh [OUT]` | builds the client image, starts the stack fresh, records phase a, restarts `snmpd`, records phase b and the notification behaviour; then, each on a fresh stack, the set survey (s), the creatable tables (r) and, against a second reference with `variant-users.conf`, damaged messages and key changes (k) |
| `capture/capture.py`, `capture/snmp.py` | the probes, with hand-built BER and USM so that malformed requests can be sent |
| `capture/survey.py` | what a set of every instance is answered, the conversations with each table whose rows a manager can create, sets of instances that do not exist, and the key changes on cloned users; `LEFT_OUT` lists objects that get only plain values |
| `capture/derive.py` | the `writes` rules of the persona, derived from the survey and those conversations |
| `capture/notify.py` | what `snmptrap` and `snmpinform` send, and which answers `snmpinform` accepts |
| `capture/compile.py CAPTURE FIXTURE` | builds the persona, tree and replay fixtures from a capture |
| `capture/persona.template.yaml` | the behaviour part of the persona |
| `capture/compare.sh [OUT]` | the same real clients against this reference and against the crate's example agent (`cargo build --example udp_agent` first; `AGENT_BIN` if the build directory is not the default) |

The captured datagrams themselves are not kept in the repository; `run.sh` makes them again.
A new capture has another engine id, other start times and other machine state.

## What the reference showed that is worth knowing

* A wrong or unknown community gets no answer.
* A v3 request for an unknown context gets no answer.
* The set survey sends only plain values to the objects of `LEFT_OUT` in `survey.py`.
* `variant-users.conf` adds users with MD5/DES, SHA-224, SHA-384 and SHA-512 keys (fictional
  pass phrases) to a second reference on `10.231.23.11`, started by `run.sh` only.
* A user with write access can create USM users and VACM rows, which change who may read.
* `rshlab.conf` fixes the engine id, so that every fresh stack of one capture has the same.
* `snmpd` allows at most 100 repeater variable bindings per get-bulk
  (`maxGetbulkResponses`'s default), shared between the repeaters.

## Lab artefacts in what was captured

The walk shows the container: 10.231.23.0/24 addresses, Docker's resolver on 127.0.0.11,
the health check's TCP connection, a container's mount points, a process table with `snmpd`
alone, and the kernel of the host that ran the lab (replaced in the fixtures).
