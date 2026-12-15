# Kill switches (docs/07 §2.4) — target: effective within 60 s

Infrastructure switches work even if rsh-farm, rsh-twin or the control plane
misbehave. They live in a separate nftables table (`inet rsh_kill`, deny only),
so reloading the zone ruleset never lifts a kill. Run from the bastion
(`ansible.cfg` forks 10; `strategy: free`).

| Scope | Command | Effect |
|---|---|---|
| Session | application (analyst UI) | drops one session, destroys its twin |
| Decoy | `kill-switch.yml -e kill_scope=decoy -e '{"kill_addresses":["198.51.100.130/32"]}'` | farm nodes drop every packet to/from the decoy addresses |
| Sensor / group | `kill-switch.yml -e kill_scope=sensor -e '{"kill_addresses":["<sensor addresses>"]}'` | hubs drop the sensors' tunnels: their decoys go dark |
| Twin farm / decoy plane | `kill-switch.yml -e kill_scope=zone` | farm: TUNs and hub dropped; twin hosts: agent stopped, bridges down (`rsh-twin-contain`) |
| Global | `kill-switch.yml -e kill_scope=all`, then power off sensors (provider API per account) | everything above; sensors dark even if a hub were bypassed |
| Lift | `kill-switch.yml -e kill_scope=clear` (two people, after review) | removes every kill on the hosts |

Automatic: a failed twin egress self-test triggers `rsh-twin-contain`.

Without Ansible (bastion down): on each farm node
`nft add element inet rsh_kill addr4 '{ 198.51.100.130/32 }'`, or for the
plane `ip link set rshtun0 down`; on twin hosts `systemctl start rsh-twin-contain`.
Last resort: provider console power-off.

## Monthly drill (docs/07 §7.9)

1. Pick a test decoy; start a probe from an external test host
   (`nc -vz <decoy> 22` every second), record T0.
2. Run the decoy switch; record when the probe stops answering (T1). Pass if
   T1 − T0 ≤ 60 s.
3. Same for one sensor, then `zone` on a non-production window; verify the
   twin bridges are down and the self-test status file reports `fail`.
4. Clear; verify decoys answer again and `rsh-twin-egress-selftest` passes.
5. Record the times and anything that needed a manual step.

Not measured yet: no real hosts exist. The kill table syntax is checked with
`nft -c`; the playbook has not been run.
