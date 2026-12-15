# deploy/ansible — host configuration

Run from the bastion (the controller), `--check --diff` first, always:

```sh
cd deploy/ansible
ansible-galaxy collection install -r requirements.yml      # pinned collections
RSH_SECRET_BACKEND=vault VAULT_ADDR=https://secrets.example.net \
  ansible-playbook playbooks/site.yml --check --diff
```

| Role | Zone | What it guarantees |
|---|---|---|
| `base` | every host | minimal packages from the provider mirror; no password logins (SSH certificates issued after SSO + MFA, or no sshd at all on sensors); chrony to the provider's NTP, no listening port; unattended security updates; auditd rules shipped off-host through rsyslog over TLS with a disk queue; **nftables ruleset generated from the zone model** (refused if not generated), loaded without `flush ruleset`, fail-closed on service stop; empty kill table; kernel hardening (`sysctl`) |
| `sensor` | z0_sensor, z0_sensor_internal | rsh-edge as an unprivileged user with exactly `CAP_NET_RAW` and `CAP_NET_ADMIN`; key from the secret store, cloud-init, or generated on first boot (T3, public key printed for enrolment); static network without DHCP/DNS (T3); the play fails if anything listens |
| `farm` | z1_farm | rsh-farm sandboxed (one capability, `CAP_NET_BIND_SERVICE`), TUN owned by its user, decoy addresses local on it with policy routing back into it, spool and recordings on an XFS project-quota volume, write-only bus credentials, sensor log relay on 6514 (mutual TLS) |
| `twin_host` | z2_twin_host | virtualisation prerequisites per driver; one bridge per twin network whose only next hop is the fake internet; layer-2 guard; Docker kept off the firewall; **egress self-test** before the agent starts and every 15 min; failure stops the agent and takes the bridges down |
| `fetch_proxy` | z2_fetch_egress | tinyproxy on the private address, serving twin hosts only, CONNECT to 80/443, no Via header; only the `tinyproxy` account may reach the internet (generated ruleset) |
| `bastion` | z5_bastion | SSH forwarding only to listed host:port pairs; TCP relay of 443 to the cluster gateway with PROXY v2; controller prerequisites |

Every variable is documented in `roles/<role>/meta/argument_specs.yml`
(enforced at run time) and defaulted in `defaults/main.yml`. Secrets are read
with the `rsh_secret` lookup (`plugins/lookup/rsh_secret.py`), never stored in
variables.

Playbooks: `site.yml` (converge), `sensor-image.yml` (bake a sensor image),
`kill-switch.yml` (decoy, sensor, zone, all, clear), `farm-upgrade.yml`
(rolling, drained), `twin-egress-selftest.yml`.

Tests (`tests/`): `twin-egress-test.sh` (containment in containers — run and
passing), `run-role-tests.sh` + `roles/*/molecule/default` (converge twice,
idempotence, verify — written, **not run here** for lack of disk space; needs
`deploy/tools/ansible-tools.Dockerfile` and `tests/target.Dockerfile`).
