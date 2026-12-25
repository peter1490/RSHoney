# Pre-exposure checklist (docs/07): sign before any decoy address answers

Two signatures (deception engineer and platform lead). Every item is evidence,
not opinion: attach the command output, or the document and who agreed it.
Items marked (L) need Legal or the data protection officer; this repository
cannot answer them.

| Environment | Commit | Date | Deception engineer | Platform lead |
|---|---|---|---|---|
| | | | | |

## Containment (docs/07 §2)

Zones and egress (§2.1, §2.2):

- [ ] `deploy/validate.sh --strict` passes on the commit being deployed, with no
      SKIP. Run it on a host with IPv6 enabled, or the fetch-proxy check skips
      its IPv6 cases.
- [ ] `python3 deploy/zones/zonectl.py check` passes on that commit (every rule
      of every generated ruleset is a flow of the model).
- [ ] The rulesets in force are the generated ones: from `deploy/ansible`,
      `ansible all -b -m script -a '../tools/nft-drift.sh /etc/nftables.d/50-rsh-zone.nft'`
      reports a match on every host.
- [ ] From the internet: only the bastion answers on 22 and 443 among our hosts,
      sensors answer on decoy services only, and the farm admits tunnels from
      sensor addresses only (scan from a test host outside).
- [ ] From corporate networks: no route to the sensors, farm or twin hosts
      (traceroute and port scan from a corporate workstation).

Twin isolation (§2.3):

- [ ] Twin egress self-test passes on every twin host:
      `ansible-playbook playbooks/twin-egress-selftest.yml`; the status file
      says `pass` and is recent.
- [ ] From a twin: DNS, HTTP, HTTPS and SMTP to real names reach the fake
      internet; ICMP and other protocols are dropped; another twin is
      unreachable.
- [ ] Fetch path: an allowed fetch leaves from the egress host's address only;
      a fetch to a private or reserved address is refused.
- [ ] No credential, key or data of a real system is inside any twin image
      (image inventory, signed by the image's owner).
- [ ] Controlled callback is off, or its approval is on file (two people).

Kill switches (§2.4):

- [ ] Each scope drilled once as [kill-switches.md](kill-switches.md) describes;
      decoy and sensor switches measured at 60 s or less, `rsh kill-switch ls`
      shows every one released afterwards.

## Internal decoys (docs/07 §3), if any

- [ ] The sensor is a forwarder: no emulation, nothing stored on it.
- [ ] The corporate firewall change is exactly the sensor's outbound tunnel,
      implemented as requested.
- [ ] Decoy names and addresses declared to the network, directory and endpoint
      teams and in monitoring and scanning tools.
- [ ] Honey accounts in the real directory cannot log on interactively and have
      no rights; every authentication attempt on them alerts.

## Platform hardening (docs/07 §4)

- [ ] Engines run unprivileged, filtered and with read-only file systems:
      `deploy/validate.sh systemd-units policy-k8s`.
- [ ] Sensors hold their tunnel key and nothing else; farm nodes hold a
      write-only bus credential and their node token.
- [ ] Image digests in `overlays/prod` are real (no zero digests) and their
      signatures verified; binaries match the signed release manifest.
- [ ] Profile bundles: `require_bundle_signature` is true and only the current
      keys are in `farm_bundle_keys` ([rotate-keys.md](rotate-keys.md)).
- [ ] Dependencies audited for the release (`cargo deny check` in the release
      pipeline) and the software bill of materials kept with it.
- [ ] Data at rest encrypted on every store volume; recorder and credential keys
      held outside the events store.
- [ ] Access: single sign-on with multi-factor authentication for every person;
      exposure and egress changes need two people (`rsh approvals ls`); audit
      records are being written (`rsh api listAuditRecords`).
- [ ] Fuzzing: the protocol engines' property tests pass on the release
      commit. Continuous fuzzing is not set up in this repository: record who
      accepts that.
- [ ] External penetration test of the platform done, findings closed.
- [ ] Internal "find the honeypot" exercise done for this wave.
- [ ] Patch policy for hosts and VM monitors named an owner.

## Operations

- [ ] A backup taken and restored once, and
      `deploy/backup/rsh-backup.sh verify <dir>` passes on the copy kept off
      the host ([backup-restore.md](backup-restore.md)); retention locks set as
      decided with the data protection officer.
- [ ] The alert rules are loaded and each notification route tested: every alert
      has a section in [alerts.md](alerts.md). Containment failure, recorder
      failure and unexpected outbound traffic (counters `twin_egress_blocked`,
      `decoy_leak_blocked`, `killed`) reach the on-call person.
- [ ] Grafana shows the dashboards of the folder "RSHoney platform" with data
      from every component.

## Attribution and operational security (docs/07 §5)

- [ ] Unattributed decoys: provider accounts, payment, registrant details, DNS,
      certificates and administration paths unrelated to the organisation; names
      and PTR records neutral; persona content checked against real company and
      personal names (§5.1).
- [ ] Branded decoys (UC2), if any: names and ranges chosen and separable from
      production; declared to rating vendors, the insurer and our own attack
      surface tools (§5.2).
- [ ] Our scanners and testers have their source addresses declared and their
      traffic tagged (§5.3).
- [ ] The list of decoy addresses, personas and profiles is restricted (§5.4).
- [ ] A prepared statement for a public breach claim, agreed with
      communications and Legal (§5.5, [public-breach-claim.md](public-breach-claim.md)).

## Legal and compliance (docs/07 §6)

Each position is written, with the name of the person who validated it:

- [ ] (L) Personal data: legal basis, impact assessment, retention, access by role.
- [ ] (L) Attempted passwords: storage and, if any, validity checking approved.
- [ ] (L) Employees and internal decoys: purpose limitation agreed with employee
      representatives where required.
- [ ] (L) Vendor licences for reference systems, twins and Replica assets, in a
      licence register.
- [ ] (L) Trademarks and look-alike pages.
- [ ] (L) Hosting providers' acceptable-use terms allow honeypots and the attack
      traffic they attract; abuse desks told where asked.
- [ ] (L) Liability for outbound harm: the technical prevention above is documented.
- [ ] (L) Evidence handling before any external use.
- [ ] (L) Malware possession, storage and sharing.
- [ ] (L) Coordinated disclosure process for unknown flaws.
- [ ] (L) Sensor countries reviewed; storage location.
- [ ] (L) The platform is passive: no inducement, no action against attackers.

## Runbooks and risks (docs/07 §7, §8)

- [ ] The incident runbooks of [README.md](README.md) read by the people on call,
      and the kill-switch test and an evidence export rehearsed.
- [ ] Each risk of docs/07 §8 has a named person, not only a role, and the list
      was reviewed for this wave.
