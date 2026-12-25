# Lab reference `krb5-kdc-1.21.3` — MIT Kerberos 1.21.3 KDC (Debian 13 package)

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal Docker network with no egress; published on 127.0.0.1 through the socat gateway (see lab/README.md).

## What runs

- Product: **MIT Kerberos, Debian packages `krb5-kdc`, `krb5-admin-server`, `krb5-user` = `1.21.3-5+deb13u2`**, built locally from `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` with packages from the Debian snapshot archive `20261123T000000Z` (see `Dockerfile`).
- Configuration: the `kdc.conf` and `krb5.conf` the package's postinst writes from debconf answers (realm and server names only). `krb5kdc` serves port 88 (UDP and TCP), `kadmind` the password changes on port 464.
- Data: the realm database is created at image build time by `seed.sh`. A fresh container starts from that state (lockouts and changed passwords of earlier runs are gone).

## Instances and ports

| service | address | hostname | deviation from stock (`entrypoint.sh`) | published on 127.0.0.1 |
|---|---|---|---|---|
| `kdc` (variant a, persona northwind) | 10.231.22.10 | kdc01 | none | 18220 -> 88/tcp |
| `kdc-toobig` | 10.231.22.11 | kdc02 | `kdc_max_dgram_reply_size = 200` | — |
| `kdc-shortskew` | 10.231.22.12 | kdc03 | `clockskew = 10` | — |
| `kdc-spake` | 10.231.22.13 | kdc04 | `spake_preauth_groups = edwards25519` | — |
| `kdc-referral` | 10.231.22.14 | kdc05 | `.kestrel.test` in `[domain_realm]`, host-based referrals | — |

The gateway forwards TCP only. UDP (and port 464) is captured from a client container on the lab network.

```sh
lab/up.sh krb5-kdc-1.21.3        # build if needed, start, wait until healthy
lab/down.sh krb5-kdc-1.21.3      # remove containers, networks and volumes
```

## Accounts (lab only, fictional persona)

Realm `NORTHWIND-TRADING.EXAMPLE`.

| principal | password | what it is for |
|---|---|---|
| `jsmith` | `Northwind2026!` | ordinary user |
| `mlopez` | `Welcome123` | ordinary user (FAST runs) |
| `dpatel` | `P@ssw0rd-IT` | ordinary user |
| `pw.change` | `Change-Me-2026` | the password change that succeeds |
| `legacy.scan` | `Summer2019` | no pre-authentication |
| `old.admin` | `OldAdmin-2018` | disabled |
| `temp.contractor` | `Contractor-2018` | expired account |
| `pw.expired` | `Expired-2019` | expired password |
| `locked.user`, `locked.tool` | `Locked-2019` | locked after two failures (policy `lockpol`) |
| `multi.etypes` | `Etypes-2026` | keys of all five encryption types |
| `rc4.only` | `Rc4Only-2016` | RC4 key only |
| `old.nopreauth` | `Disabled-Np-2019` | disabled, no pre-authentication |
| `HTTP/intranet.northwind-trading.example` | `Intranet-Svc-2019` | service |
| `MSSQLSvc/db01.northwind-trading.example:1433` | `Sql-Svc-2018` | service |
| `MSSQLSvc/legacy01.northwind-trading.example:1433` | `Legacy-Sql-2012` | service with an RC4 key only |
| `svc-backup` | `Backup-2019` | service account |
| `HTTP/old.northwind-trading.example` | `Old-Web-2015` | disabled service |
| `host/fs01.northwind-trading.example` | `Fs-Host-2020` | host service |
| `krbtgt/PARTNER.KESTREL.TEST` | `Trust-Partner-2026` | trust, for referrals |

The `krbtgt` and `kadmin` principals have random keys.

## Capturing

```sh
lab/refs/krb5-kdc-1.21.3/capture/run.sh [OUT_DIR]      # default lab/out/krb5-kdc-1.21.3
```

It needs the image (`lab/up.sh`), fetches the pinned wheels of the client (`prepare.sh`), builds the client image `rsh-proto-kerberos-capture:1` if it is missing, starts the stack fresh, writes `transcripts.json`, `klist.txt` and `versions.txt`, and takes the stack down.

- `capture/capture.py`: the scenarios, in groups. Among them `addr` (ticket addresses, NetBIOS), `susec` (microseconds of answers within one second), `time32` (times before 1970 and after 2038), `attempts` (many timestamps in one request), `aspac` (PA-PAC-OPTIONS in an AS-REQ), `tgsflags` (ticket options and faults at the TGS), `rc4sub` (RC4 subkeys), `kpwerr` (password-change requests a server cannot accept), `fast` (armor and request faults, one at a time), `fastreq` (what counts inside and outside the armor, and the label of the sealed request), `canon` (name types with and without canonicalize), `emptyaddl` (an empty additional-tickets list), `optorder` and `optfault` (which of several faults answers a request for forwarding, proxying, renewal, validation, postdating or user-to-user), `ended` (tickets past their end time, within the clock skew and beyond it), `fastopt` (whose options and server name count under FAST) and `canontrust` (the name type of a trusted realm's ticket-granting service). `--only GROUPS` limits them; `--target HOST:PORT[:KPASSWD_PORT]` runs just the client tools against another KDC (the engine, in `crates/rsh-proto-kerberos/tests/captured_mit_tools.rs`).
- `capture/kdc.py`, `der.py`: requests built field by field, so that any of them can be wrong on purpose.
- `capture/net.py`: the sockets, and the relay that records what the client tools exchange.

The persona compiled from the captures, with its provenance, is in `crates/rsh-proto-kerberos/tests/fixtures/captured-krb5-1.21.3/`.

## Behaviour to know about before capturing

- **Lockout.** `locked.user` and `locked.tool` stay locked until the container is recreated.
- **Lookaside cache.** A request repeated octet for octet within about a minute or two gets the same reply.
- **Password changes** persist in the running container.

## Assumed, deviations and known gaps

- The services have passwords, not random keys, so that a persona can plant the same ones.
- No KDC capture of a Windows-like domain exists for this engine: `lab/refs/samba-ad-4.22.11` is a Samba AD domain controller, but its KDC (port 88) is not captured here; `lab/refs/samba-4.22.11` is a file server.
- No Windows or Heimdal client was run.
