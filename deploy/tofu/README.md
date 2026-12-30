# deploy/tofu — cloud resources (OpenTofu 1.13)

Never run `apply` from this repository without the runbook
([../runbooks/bootstrap.md](../runbooks/bootstrap.md)) and approval; tests use
mocked providers and need no credential.

## Module contract (provider-neutral)

Every provider implementation exposes the same modules with the same inputs
and outputs, so a root switches provider by changing `source`.

| Module | Inputs | Outputs | hcloud | scaleway | google |
|---|---|---|---|---|---|
| `private_network` (`<p>/network`) | name, range/subnet, region, peer | `network_id` (+ `vpc_id`) | ✓ | ✓ (VPC + connector) | ✓ (VPC with a deny of its own in both directions) |
| `firewall` (`<p>/firewall`) | name, `inbound`, `outbound` from `zone-rules` | `firewall_id`, `rule_count` | ✓ (refuses empty outbound = allow-all) | ✓ (security group, drop both ways, stateful) | ✓ (allow rules for a network tag, which is `firewall_id`) |
| `host` (`<p>/host`) | name, `zone_id` (z1_farm, z2_twin_host, z2_fetch_egress, z5_bastion), location, type, image, network, private IP, firewall, user data, data volume | `id`, `ipv4`, `private_ip` | ✓ | ✓ | ✓ (+ nested virtualization) |
| `sensor` (`<p>/sensor`) | neutral name, location, type, image, firewall, user data, PTR | `id`, `ipv4` | ✓ | ✓ | ✓ |
| `dns_records` (`<p>/dns`) | zone, records | `records` | ✓ (Hetzner DNS) | ✓ (Scaleway Domains) | — |
| `zone-rules` (neutral) | rules file, zone | `inbound`, `outbound`, `public_addresses` | — | — | — |
| `sensor-cloudinit` (neutral) | neutral hostname, SensorConfig, key (T1) or none (T3), static network | `user_data`, `key_on_host` | — | — | — |

Scaleway-only: `object-store` (buckets with object lock, versioning, SSE;
Hetzner's object storage is not managed by its provider) and `kubernetes`
(Kapsule, nodes without public IPs, API server ACL to the bastion, OIDC).

Rules: firewall rules come only from `zone-rules` (generated JSON); servers get
no SSH key (certificates only); Hetzner and Scaleway data volumes are
labelled `encryption=luks` (no role sets LUKS up yet: a gap), a Google data
disk `encryption=google-managed` (Compute Engine encrypts it at rest; no
LUKS); names of sensors are validated as neutral.

## Google Cloud

The guide is [`runbooks/gcp.md`](../runbooks/gcp.md). Where the modules differ
from the others:

- `network` denies all ingress and egress of the VPC at priority 65000, above
  the implied rules and below the zone's allow rules. Google always lets an
  instance reach its metadata server, whatever the rules say.
- `firewall` rules filter the private network too: the environment sets
  `provider_firewall: all_interfaces`. IPv4 only.
- `host`: no service account, no project SSH key, no OS Login, no serial
  console, secure boot and vTPM, deletion protection. `user_data` is a startup
  script (Google's Debian images do not run cloud-init). With
  `nested_virtualization`, a machine type that cannot do it is refused
  ([Google's restrictions](https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/overview)).
- `sensor`: the image must carry cloud-init, which reads the `user-data`
  attribute.
- No separate twin host: it would need Cloud NAT, a route to the slots and
  provider rules for it.

## Roots (one per trust boundary)

`t1-sensors` (Hetzner and Scaleway), `core` (Scaleway), `control-plane`
(Scaleway), `t3-internal-sensor` (no provider), `core-gcp` and `t1-sensors-gcp`
(Google Cloud, state in a Cloud Storage bucket). Each managed root pins exact provider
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

`tofu test` plans every root and the module suites against `mock_provider`
blocks (assertions: sensors admit decoy-plane traffic only and never have open
egress; only the fetch egress host has `0.0.0.0/0` egress, only for
`fetch-egress-out`; only the bastion admits SSH; the API server is never public;
buckets require retention locks; identifying host names are refused; T3
documents carry no key; Google hosts have no service account, the VPC denies by
default, E2, Arm and other AMD machine types cannot run twins). Policies in
`deploy/policy/tofu` add static checks.
