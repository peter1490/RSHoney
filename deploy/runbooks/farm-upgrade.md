# Farm node and twin host upgrade (with drain)

Security updates install automatically (`unattended-upgrades`); reboots of
farm nodes and twin hosts are never automatic (`base_auto_reboot: false`).

```sh
ansible-playbook playbooks/farm-upgrade.yml --limit farm --check
ansible-playbook playbooks/farm-upgrade.yml --limit farm
ansible-playbook playbooks/farm-upgrade.yml --limit twin_host
```

One host at a time (`serial: 1`, stop at first failure): drain (no new
sessions; sensors fail over to the other farm nodes of their list), wait for
sessions to end (15 min maximum), upgrade packages, converge `base` + role,
reboot, **twin hosts must pass the egress self-test before taking twins
again**, check services. Twin images and VM monitors are updated with the twin
pool (rsh-twin), not here.

Kernel or nftables major upgrades: run `deploy/validate.sh nft-syntax twin-egress`
with the new nftables version first.

ASSUMED: `rsh-farm drain`, `rsh-farm sessions --count`, `rsh-twin-agent drain`
and `rsh-twin-agent sessions --count` (requested from their owners).
