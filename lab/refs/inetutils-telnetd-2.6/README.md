# Lab reference `inetutils-telnetd-2.6` — GNU inetutils telnetd (Debian 13) and BusyBox telnetd

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal Docker
network with no egress; published on 127.0.0.1 through the socat gateway (see lab/README.md).

## What runs

- **inetutils** (`Dockerfile`): Debian package `inetutils-telnetd=2:2.6-3+deb13u3`, started by
  `inetutils-inetd` through `tcpd`, running util-linux `login`; built from
  `debian:trixie-20261123-slim` (pinned by digest) with packages from the Debian snapshot
  archive `20261123T000000Z`. The only configuration change is `update-inetd --enable telnet`.
  `inetutils-syslogd` runs so that the daemon's and login's messages have somewhere to go.
- **BusyBox** (`Dockerfile.busybox`): `busybox:1.37.0-uclibc` (pinned by digest),
  `telnetd -F -l /bin/login`.

## Instances and ports

| variant | software | address | hostname | published on 127.0.0.1 |
|---|---|---|---|---|
| a | inetutils telnetd | 10.231.20.10 | nwt-term01 | 18200 |
| busybox | BusyBox telnetd | 10.231.20.11 | nwt-cam01 | 18205 |

Each is described in `<variant>/target.yaml` (format: lab/corpus/FORMAT.md §3).

```sh
lab/up.sh inetutils-telnetd-2.6        # build if needed, start, wait until healthy
lab/down.sh inetutils-telnetd-2.6      # remove containers, networks and volumes
```

## Credentials (lab only, fictional persona)

jsmith / `Northwind2026!`, mlopez / `Welcome123`, deploy / `deploy`.

## Recording conversations

`capture.py` is a scripted client that records every byte and its time. It runs from a
container on the lab network, so the server sees a real client address and no relay is in the
way:

```sh
python3 -I capture.py --target 10.231.20.10:23 --scenarios scenarios_inetutils.py --out out.json
python3 -I capture.py --target 10.231.20.11:23 --scenarios scenarios_busybox.py --out out.json
python3 -I capture.py --show out.json ID...       # readable form
```

`followups_inetutils.py` and `followups_busybox.py` are a second set (login start against the
client's speed, typeahead, echo, long lines, `^S`, `LINEMODE`, the time limit, signal keys
behind typed lines, `AYT` runs, the eighth bit with `BINARY`), recorded the same way into
`followups.json`. A scenario whose outcome varied from run to run is in the script and not in the
fixtures (`bin-high-empty`).

`--only id,id` runs a subset. The committed transcripts are in
`crates/rsh-proto-telnet/tests/fixtures/captured-*`, which also has their provenance and the
observations the personas rest on. A full run of each scenario file takes several minutes
(the login time limits are waited for).

`realclient.py` records the GNU `telnet` client on a pseudo-terminal through a relay on port 23
of its container (so that the client speaks first):

```sh
python3 -I realclient.py --target 10.231.20.10:23 --out out.json --id gnu-port-23 -- telnet 127.0.0.1
```

`pcap2transcript.py` turns a packet capture of one connection, taken on the client, into the same
format: for THC-Hydra and Ncrack, whose behaviour depends on where the server's segments are cut,
which a relay would change. Run them from a container on the lab network against the server's
own address.

## Probe set

`lab/corpus/telnet/` (generator `lab/tools/corpus/sets_telnet.py`).

## Assumed, deviations and known gaps

- **Deviations.** Published through socat: through 127.0.0.1 the server sees the gateway as the
  client, and TCP-level behaviour (urgent data in particular) is the gateway's. The recordings
  used by the tests were made inside the lab network.
- **Lab artefacts in the captures.** The kernel release in the inetutils banner is the lab
  host's. Time to the first byte varied between 2 ms and 1 s with the pace of connections.
- **Not captured.** Kerberos or other authentication exchanges beyond the first reply, encrypted
  sessions, TN3270, behaviour under `MaxStartups`-like limits of inetd, IPv6.
- The same stack on arm64 was not tried.
