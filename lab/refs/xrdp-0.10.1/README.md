# Lab reference `xrdp-0.10.1`: xrdp 0.10.1 RDP server (Debian 13 package)

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal
Docker network with no egress; published on 127.0.0.1 through the socat gateway (see
lab/README.md).

## What runs

- Product: **xrdp, Debian package `xrdp=0.10.1-3.1+deb13u2`** (with `ssl-cert=1.1.3`), built
  locally from
  `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  with packages from the Debian snapshot archive `20261123T000000Z` (see `Dockerfile`).
- Configuration: the package's `xrdp.ini` and `sesman.ini`. `entrypoint.sh` regenerates the
  self-signed certificate at start (as installing on a named host does) and starts
  `xrdp-sesman` and `xrdp` as the systemd units do.
- No X server is installed: a login is checked (PAM) and a session cannot start.

## Instances and ports

| service | address | hostname | difference from stock | published on 127.0.0.1 |
|---|---|---|---|---|
| `xrdp` | 10.231.25.10 | nwt-rdp01 | none (`security_layer=negotiate`) | 18250 |
| `xrdp-tls` | 10.231.25.11 | nwt-rdp02 | `security_layer=tls` | |
| `xrdp-tls-nokey` | 10.231.25.12 | nwt-rdp03 | `security_layer=tls`, the TLS key cannot be read | |
| `xrdp-rdp` | 10.231.25.13 | nwt-rdp04 | `security_layer=rdp` | |
| `xrdp-sysv` | 10.231.25.14 | nwt-rdp05 | started as the init script does: user `xrdp`, not in `ssl-cert` | |

```sh
lab/up.sh xrdp-0.10.1     # build if needed, start, wait until healthy
lab/down.sh xrdp-0.10.1
```

## Credentials (lab only, fictional persona)

`jsmith` / `Northwind2026!`.

## Capturing

```sh
lab/refs/xrdp-0.10.1/capture/run.sh [OUT_DIR] [--only group,group]
```

`run.sh` starts the stack fresh, runs `capture/capture.py` from a client container
(`client/Dockerfile`: FreeRDP 3, rdesktop and nmap of the same snapshot, and a scripted client
in Python, `capture/rdp.py`) on the lab network, keeps the server's logs, versions, settings and
RDP key pair, and takes the stack down. A full run takes about half an hour, most of it in the
`activation` and `timeouts` groups. After a full run (or with `GATEWAY_ONLY=1`) it also points
nmap, FreeRDP and rdesktop at 127.0.0.1:18250 and writes `gateway.json`. The client image is
built once; after a change to `client/Dockerfile`, remove `rsh-proto-rdp-capture:1` first.

Groups: `negotiation`, `malformed`, `tls`, `full`, `mcs`, `domain`, `short`, `security`,
`logon`, `demand`, `activation`, `timeouts`, `freerdp`, `rdesktop`, `nmap`, and:

| Group | What it probes |
|---|---|
| `dynvc` | dynamic virtual channels: capability versions, create responses, close, odd forms |
| `early`, `exchange` | what arrives between the last channel join and the Client Info PDU |
| `again` | a further Client Info PDU |
| `caps` | how the capability sets of the Confirm Active are read |
| `joins` | Channel Join Requests with more or fewer octets |
| `oversize` | a PDU over 32768 bytes before and after the activation |
| `escape` | the Escape key at the login window |

Probe sets: `lab/corpus/rdp/`. The persona compiled from these captures, with its conversations
and provenance, is in `crates/rsh-proto-rdp/tests/fixtures/captured-xrdp-0.10.1/`.

## Behaviour to know about before capturing

- xrdp draws its login window after the finalisation; those bytes depend on fonts and timing
  and are not reproducible.
- `INFO_AUTOLOGON` with a user name and password, or a name and password typed at the window,
  is checked through PAM. A failed check is slow (the PAM delay), and `xrdp-sesman.log` names the
  user and address.
- A connection opened and closed by the health check leaves a "header read error" pair in
  `xrdp.log`.

## Assumed, deviations and known gaps

- Only Debian's stock configuration and the variants above. Other distributions build xrdp with
  other options, and other versions behave differently.
- No session is ever started: what follows a successful login is not captured.
- Each client is seen by the server as the gateway or the client container, so TCP/IP
  fingerprints through 127.0.0.1 are those of Docker's port publishing.
- RemoteFX, H.264, audio, clipboard and drive channels are not exercised beyond their channel
  joins.
