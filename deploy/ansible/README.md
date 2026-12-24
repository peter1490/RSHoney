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
| `farm` | z1_farm | rsh-farm sandboxed (one capability, `CAP_NET_BIND_SERVICE`); the sensors' tunnel hub (userspace, udp 51820); signed desired state pulled from the control plane, and a TCP relay (8443) through which sensors pull theirs; kill files; signed recordings; attacker state in the farm's own bus bucket; spool and recordings on an XFS project-quota volume; sensor log relay on 6514 (mutual TLS) |
| `twin_host` | z2_twin_host | virtualisation prerequisites per driver; one bridge per twin network whose only next hop is the fake internet; layer-2 guard; Docker kept off the firewall; **egress self-test** before the agent starts and every 15 min; failure stops the agent and takes the bridges down |
| `fetch_proxy` | z2_fetch_egress | tinyproxy on the private address, CONNECT to 80 and 443 only (plain requests refused), no Via header; nftables refuses the proxy's account every reserved, private, link-local, loopback, metadata and own address; only that account may reach the internet (generated ruleset) |
| `bastion` | z5_bastion | SSH forwarding only to listed host:port pairs; TCP relay of 443 to the cluster gateway with PROXY v2; controller prerequisites |

Every variable is documented in `roles/<role>/meta/argument_specs.yml`
(enforced at run time) and defaulted in `defaults/main.yml`. Secrets are read
with the `rsh_secret` lookup (`plugins/lookup/rsh_secret.py`), never stored in
variables.

Playbooks: `site.yml` (converge), `sensor-image.yml` (bake a sensor image),
`kill-switch.yml` (decoy, sensor, zone, all, clear), `farm-upgrade.yml`
(rolling, drained), `twin-egress-selftest.yml`.

Tests: `tests/twin-egress-test.sh` (twin containment in containers),
`../tests/` (rendered configurations parsed by the real binaries, systemd
units, the fetch proxy), and `run-role-tests.sh` + `roles/*/molecule/default`
(converge twice, idempotence, verify). The last needs privileged containers and
the Docker socket. It first passed on 23 December 2026 (Docker Desktop, arm64)
on stand-in containers, and on 24 December on Linux x86_64 (cgroup v1), each role
on its own: nothing here has converged a real host. The containers
share the Docker host's kernel, so `tests/target.Dockerfile` masks the units
that would change it; do not run a systemd image without that there.
