# Replace a compromised or burned sensor

Sensors are immutable and hold one secret (the tunnel key). They are replaced,
never repaired.

1. **Cut** (≤ 60 s): `ansible-playbook playbooks/kill-switch.yml -e kill_scope=sensor -e '{"kill_addresses": ["<sensor IPv4>/32", "<sensor IPv6>/128"]}'`
   — the farm hubs drop its tunnel; its decoys go dark.
2. **Preserve**: snapshot the server through the provider API (evidence
   bucket, COMPLIANCE lock) before deletion; export the farm's records of the
   sensor's sessions.
3. **Revoke**: remove its public key from the hub configuration; delete
   `sensors/<id>/tunnel-key`; revoke its log client certificate.
4. **Destroy**: remove it from `var.sensors`, plan (review that only this sensor
   is destroyed), apply. If burned (docs/07 runbook "decoy burned"), retire its
   addresses and persona too: do not reuse them.
5. **Replace**: [add-sensor.md](add-sensor.md) with a new name, new key, new
   address.
6. Remove the old address from `zones/environments/<env>.yaml`, regenerate,
   converge the farm, then `kill-switch.yml -e kill_scope=clear` only after the
   remaining kills are reviewed (clear lifts every kill on the host).
