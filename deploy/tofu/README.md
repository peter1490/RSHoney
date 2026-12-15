# deploy/tofu — cloud resources (OpenTofu 1.13)

Never run `apply` from this repository without the runbook
([../runbooks/bootstrap.md](../runbooks/bootstrap.md)) and approval; tests use
mocked providers and need no credential.

## Module contract (provider-neutral)

Every provider implementation exposes the same modules with the same inputs
and outputs, so a root switches provider by changing `source`.

| Module | Inputs | Outputs | hcloud | scaleway |
|---|---|---|---|---|
| `private_network` (`<p>/network`) | name, range/subnet, region, peer | `network_id` (+ `vpc_id`) | ✓ | ✓ (VPC + connector) |
| `firewall` (`<p>/firewall`) | name, `inbound`, `outbound` from `zone-rules` | `firewall_id`, `rule_count` | ✓ (refuses empty outbound = allow-all) | ✓ (security group, drop both ways, stateful) |
| `host` (`<p>/host`) | name, `zone_id` (z1_farm, z2_twin_host, z2_fetch_egress, z5_bastion), location, type, image, network, private IP, firewall, user data, data volume | `id`, `ipv4`, `private_ip` | ✓ | ✓ |
| `sensor` (`<p>/sensor`) | neutral name, location, type, image, firewall, user data, PTR | `id`, `ipv4` | ✓ | ✓ |
| `dns_records` (`<p>/dns`) | zone, records | `records` | ✓ (Hetzner DNS) | ✓ (Scaleway Domains) |
| `zone-rules` (neutral) | rules file, zone | `inbound`, `outbound`, `public_addresses` | — | — |
| `sensor-cloudinit` (neutral) | neutral hostname, SensorConfig, key (T1) or none (T3), static network | `user_data`, `key_on_host` | — | — |

Scaleway-only: `object-store` (buckets with object lock, versioning, SSE;
Hetzner's object storage is not managed by its provider) and `kubernetes`
(Kapsule, nodes without public IPs, API server ACL to the bastion, OIDC).

Rules: firewall rules come only from `zone-rules` (generated JSON); servers get
no SSH key (certificates only); data volumes are labelled `encryption=luks`
and opened with LUKS by role `farm` (neither provider encrypts block volumes
with a customer key by default); names of sensors are validated as neutral.

## Roots (one per trust boundary)

`t1-sensors` (both providers), `core` (Scaleway), `control-plane` (Scaleway),
`t3-internal-sensor` (no provider). Each managed root pins exact provider
versions, commits `.terraform.lock.hcl` (linux/darwin, amd64/arm64), keeps its
state in its own account's bucket (`backend.hcl.example`) and **enforces
client-side state and plan encryption**:

```sh
export TF_VAR_state_passphrase="$(secret-store read tofu/<boundary>/state-passphrase)"   # wrapper, never a file
tofu init -backend-config=backend.hcl
tofu plan -out plan.bin      # plan files are encrypted too
```

## Tests

```sh
deploy/validate.sh tofu-fmt tofu-validate-test
```

`tofu test` plans every root and five module suites against `mock_provider`
blocks (assertions: sensors admit decoy-plane traffic only and never have open
egress; only the fetch egress host has `0.0.0.0/0` egress, only for
`fetch-egress-out`; only the bastion admits SSH; the API server is never public;
buckets require retention locks; identifying host names are refused; T3
documents carry no key). Policies in `deploy/policy/tofu` add static checks.
