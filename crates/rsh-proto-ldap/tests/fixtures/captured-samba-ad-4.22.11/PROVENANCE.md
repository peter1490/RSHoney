# Provenance: `captured-samba-ad-4.22.11`

Everything here was read from a running Samba 4.22.11 Active Directory domain controller
(lab reference `samba-ad-4.22.11`, `lab/refs/samba-ad-4.22.11/`) on **2026-12-24 UTC**.
Nothing comes from memory except the items under "Assumed" below.

## Reference system

| | |
|---|---|
| Packages | `samba-ad-dc 2:4.22.11+dfsg-0+deb13u1`, `libldb2 2:2.11.0+samba4.22.11+dfsg-0+deb13u1` (`samba --version`: `4.22.11-Debian-4.22.11+dfsg-0+deb13u1`) |
| Base image | `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` |
| Package source | `snapshot.debian.org` `20261123T000000Z` |
| Provisioning | `samba-tool domain provision` with its defaults (`provision.sh`), then `seed.sh` (fictional accounts; lab passwords only) |
| Server settings | as packaged: `ldap server require strong auth` default, functional level as provisioned |

Client tools (image `rshlab/samba-ad-tools`, `tools/Dockerfile`): Debian 13 ldap-utils, nmap
7.95, tshark, `samba-common-bin 2:4.22.11+dfsg-0+deb13u1`; from PyPI impacket 0.13.1,
bloodhound 1.9.0, ldapdomaindump 0.10.0, ldap3 2.9.1.

## Files

| File | What it is | How it was taken |
|---|---|---|
| `scenarios.yaml`, `reference.json` | 440 conversations over LDAP and LDAPS (rootDSE, searches, filters, controls, paging, sort, compare, writes, binds, StartTLS, malformed messages) and every byte received | `cargo run --example lab_scenarios -- run` against the gateway (`127.0.0.1:18280/18281`); first-byte times removed |
| `collector-scenarios.yaml`, `collector-reference.json` | 24 paged searches after a simple bind over LDAPS: what BloodHound.py 1.9.0 sends for `-c DCOnly` (filters, attributes, scopes, page size 200 and SD flags 5 read from `bloodhound/ad/domain.py` of the installed package; `lastLogon` and `lastLogonTimestamp` left out of the user search) and common enumeration queries written from general knowledge of tools like windapsearch | `lab_scenarios run`, as above, from a freshly started reference |
| `cldap.json` | 184 datagrams (netlogon pings in every `NtVer`, `User`, `AAC` and `Domain*` variant, root DSE reads) and the answers | `capture/cldap_probe.py` from inside the lab network |
| `ntlm.json` | 58 SASL NTLM and GSS-SPNEGO bind sequences (clear and TLS; sign, seal, none; wrong password, account states, channel bindings, anonymous, name forms) with the search after each | `capture/ntlm_probe.py` |
| `directory.yaml` | the whole directory (2462 entries, 1500 attribute types) as an ordinary user reads it, plus the entries it can only list | `capture/dump.sh`, then `capture/gen_directory.py` |
| `persona.yaml` | what the engine is told; each block names the scenarios its values were read from | by hand from the three recordings |
| `ntlm.yaml` | the NTLM CHALLENGE and SPNEGO behaviour | read from `ntlm.json` and the SASL scenarios; the flag rules were not observed one flag at a time (see the file) |

The CLDAP and NTLM probes were taken a second time with `capture/run.sh probes 10.231.28.10`
and matched the recorded files in all 184 and 58 cases, after blanking the times, the change
counter and the NTLM challenge and clock.
The 440 conversations were recorded a second time from a freshly started reference: 432
matched in the same way, and the other 8 differ only in logon history (`lastLogon` of one
account, `lastLogonTimestamp` with its `uSNChanged` and `whenChanged` of another).

## Normalisation used by the replay tests

`tests/samba_ad_replays.rs` blanks: digits of generalised times, the value of
`highestCommittedUSN`, the NTLM server challenge and timestamp. `tests/samba_ad_ntlm.rs`
blanks the challenge and timestamp, compares the first 300 bytes of the search after a
bind, and treats a TCP reset like an orderly close. The replay tests list by name the
scenarios they compare as unordered sets or expect to differ.

## Client tools: reference against engine

`capture/run.sh tools` against the reference and against the engine serving this fixture
(`lab_scenarios serve`) on the same lab network. Outputs are compared after replacing the
target address and normalising the day's times, `highestCommittedUSN`, latency and MAC
address. Against a reference that had served the other captures, all 23 were identical.
Against a freshly started reference 22 were: `GetADUsers` printed no last logon for
`mlopez` there, and the last logon of the dump against the engine (logon history, below).

| Output (23 files) | Exit, both sides |
|---|---|
| `nmap` `ldap-rootdse` (389, 636, UDP), `ldap-search` (389, 636, anonymous) | 0 |
| `ldapsearch` root DSE, users, StartTLS | 0 |
| `ldapsearch` anonymous base / clear-text bind / disabled account / wrong password | 1 / 8 / 49 / 49 |
| `net ads lookup`, `net ads info` | 0 |
| impacket `GetADUsers`, `GetADComputers`, `GetUserSPNs`, `GetNPUsers`, `findDelegation` | 0 |
| `ldapdomaindump` (NTLM): the session is terminated on both | 1 |
| `ldapdomaindump -at SIMPLE` over LDAPS: the same files | 0 |
| `bloodhound-python` (`-c DCOnly`, NTLM): the session is terminated on both | 1 |

Also run once against both, with the same end: `bloodhound-python --use-ldaps` and
`ldapdomaindump` over `ldaps://` with NTLM (both terminate the session at the bind).

## Not modelled

- Logon history: `lastLogon`, `lastLogonTimestamp`, `logonCount` and `badPwdCount` stay as
  they were when the directory was dumped. On a freshly started reference, NTLM and simple
  binds over LDAPS, three wrong passwords included, moved none of `badPwdCount`, `lastLogon`
  and `logonCount` either; other ways of logging on were not observed. The domain has no
  lockout threshold (`lockoutThreshold: 0`).

## Assumed (not captured)

- Flag rules of the NTLM challenge beyond the combinations the probes sent.
- The limit of five change-notification searches on a connection, and the details of change
  notification beyond the request being accepted.
- Unknown `searchOptions` flags are accepted and ignored.
- Ranged retrieval beyond `member`, and ranges above 1500 values.
- The rate and size limits of the CLDAP responder: the reference has none. They are a
  deliberate difference (the decoy answers 4 datagrams at once, then 1 per second).
- Behaviour over an anonymous NTLM bind that asked for signing or sealing, past the first
  plain message (which the reference answers by resetting the connection).
