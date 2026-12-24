# Provenance: `captured-samba-ad-4.22.11`

Everything here was read from a running Samba 4.22.11 Active Directory domain controller
(lab reference `samba-ad-4.22.11`, `lab/refs/samba-ad-4.22.11/`) on **2026-12-24 UTC**.
What does not come from it is listed under "Assumed" below, the settings `persona.yaml`
marks "not observed" among them.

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
bloodhound 1.9.0, ldapdomaindump 0.10.0, ldap3 2.9.1. windapsearch 0.3.0 was built from the
Go module proxy (`lab/refs/samba-ad-4.22.11/README.md`).

## Files

| File | What it is | How it was taken |
|---|---|---|
| `scenarios.yaml`, `reference.json` | 440 conversations over LDAP and LDAPS (rootDSE, searches, filters, controls, paging, sort, compare, writes, binds, StartTLS, malformed messages) and every byte received | `cargo run --example lab_scenarios -- run` against the gateway (`127.0.0.1:18280/18281`); first-byte times removed |
| `collector-scenarios.yaml`, `collector-reference.json` | 24 paged searches after a simple bind over LDAPS: what BloodHound.py 1.9.0 sends for `-c DCOnly` (filters, attributes, scopes, page size 200 and SD flags 5 read from `bloodhound/ad/domain.py` of the installed package; `lastLogon` and `lastLogonTimestamp` left out of the user search) and common enumeration queries written from general knowledge of tools like windapsearch | `lab_scenarios run`, as above, from a freshly started reference |
| `fixes-read-scenarios.yaml`, `fixes-read-reference.json` | 355 conversations that change nothing: netlogon pings over TCP, controls, security descriptors by reader, constructed attributes, filter and matching forms, request sizes | one `lab_scenarios run` of the file against a freshly started reference |
| `fixes-write-scenarios.yaml`, `fixes-write-reference.json` | 425 conversations that write or depend on earlier writes: what ordinary accounts may change (own attributes, DNS records), what a domain administrator's adds, modifies, renames and deletes leave behind, protocol edges | one `lab_scenarios run` of the file, in file order, against a freshly started reference; reading steps end after 400 ms of silence |
| `account-scenarios.yaml`, `account-reference.json` | 71 conversations that write accounts over LDAP and then sign in to them: added users and computers, enabled, disabled, expired, reset, renamed and deleted ones | one `lab_scenarios run` of the file, in file order, against a freshly started reference |
| `control-scenarios.yaml`, `control-reference.json` | 53 conversations on request controls on every operation, and paged searches with sizes of zero and below | as above |
| `descriptor-scenarios.yaml`, `descriptor-reference.json` | 26 conversations that write security descriptors and read them back | as above |
| `admin-scenarios.yaml`, `admin-reference.json` | 333 conversations: what a domain administrator's writes are refused for (values, names, classes, account and group rules), how numbers and times are kept, password changes | as above |
| `names-scenarios.yaml`, `names-reference.json` | 133 conversations: escaping in the DNs written back, DN forms read and refused, range options, and linked attributes after renames, moves and deletes | as above |
| `cldap.json` | 184 datagrams (netlogon pings in every `NtVer`, `User`, `AAC` and `Domain*` variant, root DSE reads) and the answers | `capture/cldap_probe.py` from inside the lab network |
| `cldap-fixes.json` | 55 datagrams: other scopes and operations, binds, several messages in one datagram, bytes behind a message, odd user names | sent by a throw-away script from inside the domain controller's container, one socket each |
| `ntlm.json` | 58 SASL NTLM and GSS-SPNEGO bind sequences (clear and TLS; sign, seal, none; wrong password, account states, channel bindings, anonymous, name forms) with the search after each | `capture/ntlm_probe.py` |
| `directory.yaml` | 2462 entries and 1500 attribute types, as an ordinary user reads them, plus the entries it can only list. **Not the whole directory** (next section) | `capture/dump.sh`, then `capture/gen_directory.py` |
| `persona.yaml` | what the engine is told; each block names the scenarios its values were read from | by hand from the recordings |
| `ntlm.yaml` | the NTLM CHALLENGE and SPNEGO behaviour | read from `ntlm.json` and the SASL scenarios; the flag rules were not observed one flag at a time (see the file) |

The CLDAP and NTLM probes were taken a second time with `capture/run.sh probes 10.231.28.10`
and matched the recorded files in all 184 and 58 cases, after blanking the times, the change
counter and the NTLM challenge and clock.
The 440 conversations were recorded a second time from a freshly started reference: 432
matched in the same way, and the other 8 differ only in logon history (`lastLogon` of one
account, `lastLogonTimestamp` with its `uSNChanged` and `whenChanged` of another).

## What `directory.yaml` leaves out

- The 1400 entries under `CN=DisplaySpecifiers,CN=Configuration` (language tables of the
  administration consoles). A subtree search of the configuration partition returns that
  many entries fewer than the reference's.
- `nTSecurityDescriptor` outside the domain partition: the 2159 entries of the
  configuration, schema, `DomainDnsZones` and `ForestDnsZones` partitions have none. A search
  there with the SD flags control gets a descriptor from the reference and none from the
  engine; without the control an ordinary user gets none from either.
- The operational and constructed attributes of those four partitions. The engine computes
  `canonicalName`, `createTimeStamp`, `modifyTimeStamp`, `structuralObjectClass` and
  `subSchemaSubEntry` for them.

## Normalisation used by the replay tests

`tests/samba_ad_replays.rs` blanks: digits of generalised times, the value of
`highestCommittedUSN`, the NTLM server challenge and timestamp. `tests/samba_ad_ntlm.rs`
blanks the challenge and timestamp, compares the first 300 bytes of the search after a
bind, and treats a TCP reset like an orderly close. The replays of the sets that write
(`fixes-write`, `account`, `control`, `descriptor`, `admin`, `names`) compare the decoded
messages, after blanking times, leaving out the attributes that count changes and logons,
masking `objectGUID`, `objectSid` and drawn `sAMAccountName`s, ordering `member` and
`tokenGroups` values and dropping the number after `value #` in an error text. The replay
tests list by name the scenarios they compare as unordered sets or expect to differ.

## Client tools: reference against engine

`capture/run.sh tools` and `capture/run.sh windapsearch` against the reference and against
the engine serving this fixture (`lab_scenarios serve`) on the same lab network. Outputs are
compared after replacing the target address and normalising the day's times,
`highestCommittedUSN`, latency and MAC address. From a freshly started reference, 22 of the
23 outputs of `tools` were identical: `GetADUsers` printed no last logon for `mlopez` there
and the last logon of the dump against the engine (logon history, below), which also shows
in one JSON file of the simple-bind dump.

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

windapsearch 0.3.0 (30 outputs; `--secure` through the TLS relay of `run.sh windapsearch`),
three runs each, the entries of the runs compared as a set because the tool prints them in no
fixed order:

| Output | Both sides |
|---|---|
| `metadata`, `users`, `groups`, `computers`, `admin-objects`, `domain-admins`, `gpos`, `privileged-users`, `unconstrained`, `user-spns`, each plain and `--full`; `members`, `search`, `custom` (AS-REP filter), JSON output | 0; the same entries, apart from logon history in five outputs |
| anonymous `metadata` | 0, the same |
| anonymous `users` | 1, `Operations Error` |
| simple bind without TLS | 1, `Strong Auth Required` |
| `--ntlm`, with and without `--secure` | 1, the connection ends at the bind |
| wrong password | 1, `invalid Credentials` |

## Not modelled

- Logon history: `lastLogon`, `lastLogonTimestamp`, `logonCount` and `badPwdCount` stay as
  they were when the directory was dumped. On a freshly started reference, NTLM and simple
  binds over LDAPS, three wrong passwords included, moved none of `badPwdCount`, `lastLogon`
  and `logonCount` either; other ways of logging on were not observed. The domain has no
  lockout threshold (`lockoutThreshold: 0`).

The other known differences are listed in the crate's `README.md`.

## Assumed (not captured)

- Everything `persona.yaml` marks "not observed":
  - engine bounds: decoding depth and element, filter, attribute and value counts, entries
    and filter steps examined by one search, bytes kept per event, idle and lifetime
    timeouts, operations per connection, and the bounds of the write overlay;
  - the bind diagnostics of an expired password (`data 532`) and a locked account (`775`),
    taken from the documented Active Directory codes; the answers to anonymous and
    unauthenticated binds being refused, which the reference does not do; the answer to an
    unsupported protocol version, which the reference accepts;
  - the result codes of a referral, `unwillingToPerform`, a refused write, an existing
    entry, a delete of a non-leaf, a full overlay, StartTLS unavailable, the notice of
    disconnection, busy, idle timeout and a refused SASL layer;
  - bytes a client sends behind a StartTLS request (discarded);
  - BER forms other than those of the malformed-message scenarios.
- Flag rules of the NTLM challenge beyond the combinations the probes sent.
- The limit of five change-notification searches on a connection, and the details of change
  notification beyond the request being accepted.
- Unknown `searchOptions` flags are accepted and ignored.
- Ranged retrieval beyond `member`, and ranges above 1500 values.
- The rate and size limits of the CLDAP responder: the reference has none. They are a
  deliberate difference (the decoy answers 4 datagrams at once, then 1 per second).
- Behaviour over an anonymous NTLM bind that asked for signing or sealing, past the first
  plain message (which the reference answers by resetting the connection).
- Where between 64 MiB and 256 MiB a declared request length is refused before it arrives.
- A few request combinations: not sent, the survey needs the server to stay up.
