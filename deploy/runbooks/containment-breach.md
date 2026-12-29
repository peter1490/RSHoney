# Containment breach suspected (docs/07 §7.1)

Twin escape, a flow that should not exist, a failed egress self-test, or an
`RshTwinGateClosed` / `RshTwinsRefused` alert nobody can explain. Treat it as
real until shown otherwise: **stop first, look afterwards.**

Who: anyone on call may stop things. Two people lift them.

## 1. Stop (target 60 s)

Use both; they are independent ([kill-switches.md](kill-switches.md)).

1. Console: `rsh kill-switch engage --scope twin_farm --reason "<incident>"`.
   If anything beyond the twin hosts may be affected, use `--scope global`.
2. From the bastion, in `deploy/ansible/`:
   `ansible-playbook playbooks/kill-switch.yml -e kill_scope=zone`
   (`kill_scope=all`, then power off the sensors at their provider, when the
   farm itself is suspect).
3. A twin host that does not answer the playbook: `systemctl start rsh-twin-contain`
   on it; else power it off in the provider console.

## 2. Preserve, before changing anything

- Snapshot the suspect twin and farm hosts through the provider (evidence
  bucket, COMPLIANCE lock). Do not reboot first: memory and conntrack are lost.
- On each suspect host, to a directory you will copy off:
  `journalctl --since "-24 h" -o export`, `nft list ruleset`, `ss -tupn`,
  `ip route show table all`.
- The central copies (audit logs, flow records, events) are the trusted ones;
  what is on a suspect host is not.

## 3. Find out what happened

- Which sessions had a twin then: `rsh sessions search --from <RFC3339> --to <RFC3339>`;
  `rsh sessions custody <session id>` for each candidate.
- Open a case and attach them: `rsh cases create --title "containment <date>" --severity critical`,
  `rsh cases add-item <case id> --kind session --ref <session id>`.
- Did anything leave? Flow logs and the provider's traffic graphs for the twin
  hosts and the fetch proxy, and the drop counters of `nft list ruleset`.
  **Traffic reached a third party:** follow [abuse-complaint.md](abuse-complaint.md)
  without waiting for one.
- Who else must know: security lead now; Legal and the data protection officer
  if a third party or personal data is involved.

## 4. Recover

1. Never repair a suspect twin host: destroy it and build a new one
   (`ansible-playbook playbooks/site.yml --limit <new host>`).
2. Rotate everything the host held or could read ([rotate-keys.md](rotate-keys.md)).
3. `/usr/local/sbin/rsh-twin-egress-selftest /etc/rsh/twin/selftest.conf` must
   pass on every twin host.
4. Lift, after review by a second person:
   `ansible-playbook playbooks/kill-switch.yml -e kill_scope=clear`. Contained
   twins stay contained: add `-e kill_clear_twins=true` once the hosts that run
   twins are new or cleared ([kill-switches.md](kill-switches.md)). Then
   release the console switch: `rsh approvals request --kind killswitch.release --object <switch id> --reason "…"`,
   the second person `rsh approvals approve <approval id>`, you
   `rsh approvals execute <approval id>`.
5. A twin gate that closed stays closed after the switch is lifted
   (`RshTwinGateClosed` keeps firing, twins are refused) unless
   `twins.auto_rearm` is set: `systemctl restart rsh-farm` on each farm node, one
   at a time. A restart cuts its sessions after the drain deadline.

## Done when

The path the attacker used is named and closed, a test fails without the fix,
the egress self-test passes everywhere, and the case is written up.
