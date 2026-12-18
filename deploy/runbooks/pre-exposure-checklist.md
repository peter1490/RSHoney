# Pre-exposure checklist (docs/07) — sign before any decoy address answers

Two signatures (deception engineer + platform lead). Every item is evidence,
not opinion: attach the command output.

**Containment**
- [ ] `deploy/validate.sh --strict` passes on the commit being deployed (no SKIP).
- [ ] `zonectl.py check` passes against the **deployed** rulesets
      (`nft list table inet rsh_zone` from each host, `zonectl.py check-file`).
- [ ] Twin egress self-test passes on every twin host (`playbooks/twin-egress-selftest.yml`);
      status file `pass` and recent.
- [ ] From a twin: DNS, HTTP, HTTPS, SMTP to real names reach the fake internet;
      ICMP and other protocols are dropped; another twin is unreachable.
- [ ] Fetch path: an allowed fetch leaves from the egress host's address only;
      a fetch to a private or reserved address is refused.
- [ ] From the internet: only the bastion answers on 22/443 among our hosts;
      sensors answer on decoy services only; farm admits tunnels only from
      sensor addresses (external scan from a test host).
- [ ] Kill switches drilled; decoy and sensor switches measured ≤ 60 s.

**Platform**
- [ ] Image digests in `overlays/prod` are real (no zero digests) and verified
      by the policy controller; binaries match the signed release manifest.
- [ ] External penetration test of the platform done (docs/07 §4); findings closed.
- [ ] Backups taken and one restore tested; retention locks set as decided with the DPO.
- [ ] Alerting on: containment failure, recorder failure, unexpected outbound
      (counters `twin_egress_blocked`, `decoy_leak_blocked`, `killed`).

**Attribution (docs/07 §5.1) and declarations (§3, §5.2)**
- [ ] Sensors' accounts, payment, registrant details, DNS and certificates are
      unrelated to the organisation; names and PTRs neutral; persona content
      checked against real company and personal names.
- [ ] Internal decoys declared to the network, directory and endpoint teams and
      in monitoring/scanning tools; corporate firewall request implemented exactly.
- [ ] Branded decoys (UC2) declared to rating vendors/insurer where applicable;
      communication line ready.
- [ ] Provider acceptable-use terms reviewed for honeypots (not done: S6).
