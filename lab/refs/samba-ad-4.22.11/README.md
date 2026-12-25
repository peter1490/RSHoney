# Lab reference `samba-ad-4.22.11`

Samba 4.22.11 as an Active Directory domain controller, from the Debian 13 packages
(`samba-ad-dc 2:4.22.11+dfsg-0+deb13u1`, snapshot `20261123T000000Z`), provisioned with
`samba-tool domain provision` at its defaults and seeded with a fictional company
(`seed.sh`). The provisioning happens at build time, so every start is the same domain.

```
lab/up.sh samba-ad-4.22.11        # builds if needed, waits until LDAP and LDAPS answer
lab/down.sh samba-ad-4.22.11
```

| Address | What |
|---|---|
| `127.0.0.1:18280` | LDAP (through the gateway) |
| `127.0.0.1:18281` | LDAPS (through the gateway) |
| `10.231.28.10` (lab network) | the domain controller: LDAP 389/tcp and udp (CLDAP), 636, 88, 445 |

The network is internal (no egress). The server sees every gateway client as `10.231.28.2`.

## Domain

`northwind-trading.example`, NetBIOS `NORTHWIND`, DC `nwt-dc01`. **Lab values only:** the
passwords below exist for this reference and nowhere else.

| Account | Password | State |
|---|---|---|
| `Administrator` | `LabAdmin-2026!` | |
| `jsmith` | `Northwind2026!` | Finance |
| `mlopez` | `Welcome123` | Helpdesk; the account the captures bind as |
| `dpatel` | `P@ssw0rd-IT` | IT-Admins (in Domain Admins) |
| `tbaker` | `Spring2025!` | disabled (data 533) |
| `ewilson` | `Autumn2024!` | expired (701) |
| `newstarter` | `Changeme123!` | must change password (773) |
| `night-ops` | `NightShift-2026` | no logon hours (530) |
| `kiosk` | `Kiosk-2026!` | other workstations only (531) |
| `svc-backup` | `Backup-2019!` | Backup Operators |
| `svc-sql` | `SqlSvc-2020!` | SPNs (Kerberoastable) |
| `svc-legacy` | `Legacy-2015!` | no pre-authentication (AS-REP roastable) |

Computers `NWT-WS01`, `NWT-FS01`, `NWT-SQL01`.

## Captures

`capture/run.sh` takes them again (see its head). The tools image (`tools/Dockerfile`) holds
ldap-utils, nmap 7.95, tshark, Samba's `net`, impacket 0.13.1, BloodHound.py 1.9.0,
ldapdomaindump 0.10.0 and ldap3 2.9.1.

| Command | Takes |
|---|---|
| `run.sh build` | the tools image |
| `run.sh dump OUT` | the whole directory, as `mlopez` and `Administrator` see it |
| `run.sh tools IP OUT` | what each client tool prints against `IP` |
| `run.sh probes IP OUT` | CLDAP and NTLM answers |
| `run.sh windapsearch IP OUT BINARY` | what each windapsearch module prints against `IP` |

`capture/gen_directory.py` turns the dump into `directory.yaml` of the engine fixture
(`crates/rsh-proto-ldap/tests/fixtures/captured-samba-ad-4.22.11/`, which says what each
file holds in its `PROVENANCE.md`).

windapsearch is not in the tools image: it is neither on PyPI nor in Debian. Release 0.3.0
(BSD 3-Clause) builds from the Go module proxy, without cgo:

```
CGO_ENABLED=0 GOBIN=OUT go install github.com/ropnop/go-windapsearch/cmd/windapsearch@v0.3.0
capture/run.sh windapsearch 10.231.28.10 RESULTS OUT/windapsearch
```

With `--secure` that release opens a plain TCP connection to port 636, so the script puts a
TLS relay (socat, pinned by digest) between the tool and the target.
