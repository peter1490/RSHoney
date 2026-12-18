# deploy/ — standing the platform up, with containment enforced by infrastructure

Everything needed to build the platform reproducibly: the zone model of
[docs/07 §2.1](../docs/07-security-safety-and-legal.md#21-zones) as code, host
configuration (Ansible), cloud resources (OpenTofu), the control plane on
Kubernetes (Kustomize), project policies, and runbooks. **Nothing here has been
applied anywhere**: no provider account, credential or exposure exists. Every
address and name is a documentation placeholder (RFC 5737, RFC 3849,
`*.example`), and nothing names who operates the platform (docs/07 §5.1).

| Path | What | Owner of the content |
|---|---|---|
| [`zones/`](zones/README.md) | **Zone model** (`zones.yaml`), per-environment addresses, generator and independent checker (`zonectl.py`), negative fixtures | this directory |
| [`ansible/`](ansible/README.md) | Roles `base`, `sensor`, `farm`, `twin_host`, `fetch_proxy`, `bastion`; inventories; playbooks (site, sensor image, kill switch, rolling upgrade, twin self-test); container tests | this directory |
| [`tofu/`](tofu/README.md) | Provider-neutral module contract, Hetzner Cloud and Scaleway implementations, roots per trust boundary, lock files, `tofu test` with mocked providers | this directory |
| [`k8s/`](k8s/README.md) | Kustomize base and `dev`/`prod` overlays for Z3 (API, console, SSO, workers, intake, data-store connection points), vendored schemas | this directory |
| [`policy/`](policy/README.md) | conftest (Rego) project rules over Kubernetes, OpenTofu, Ansible and generated firewall rules, with unit tests | this directory |
| [`runbooks/`](runbooks/) | Bootstrap, sensors, keys, kill switches, backup/restore, DR, upgrades, pre-exposure checklist | this directory |
| [`tools/`](tools/) | Tool images: `nettest.Dockerfile` (30 MB, nft checks and the twin test), `ansible-tools.Dockerfile` (~1 GB, ansible-lint and role tests) with hash-locked Python requirements | this directory |
| `validate.sh` | Every offline check, one line each | this directory |
| `dev/`, `docker/` | Local development stack and container images | other owners |

## How it fits together

```
deploy/zones/zones.yaml ──► zonectl.py generate ──► ansible/inventories/<env>/zone-rules/<zone>.nft   (host firewalls, nftables)
  + environments/<env>.yaml                    ├──► tofu/zone-rules/<env>.json                    (provider firewalls)
                                                ├──► k8s/overlays/<env>/generated/networkpolicies.yaml
                                                └──► tofu/roots/t3-internal-sensor/corp-firewall-request.<env>.json
                        zonectl.py check ◄──── reads every artefact back, maps each rule to a flow; anything unlisted fails
```

The zone model is the single source of truth: no firewall rule, security
group or NetworkPolicy is written by hand. Default deny in both directions.
The model encodes, as machine-checked invariants: sensors initiate their
tunnel and accept no management connection; Z3 never initiates towards Z0–Z2;
farm, twin hosts and twins have no internet route except the fetch path
through the dedicated egress host (its own address, 80/443 only, no reserved
destinations, only the proxy's account); twins reach only the fake internet —
not the farm's management plane, not each other (layer 2 and layer 3);
corporate networks have no route to the farm or twins and an internal sensor's
only flow is its tunnel; administration has one path (bastion, SSH
certificates issued after SSO + MFA; console behind SSO + MFA).

## Use

```sh
deploy/validate.sh                 # every check; PASS / FAIL / SKIP per line
deploy/validate.sh --list          # names of the checks
python3 deploy/zones/zonectl.py generate && python3 deploy/zones/zonectl.py check   # after editing the model
```

Change a flow: edit `zones/zones.yaml` (and the addresses in
`zones/environments/<env>.yaml`), run `generate`, commit the model and the
regenerated artefacts together; `check` (and `validate.sh`) fail on any drift.

Deploying is described in [runbooks/bootstrap.md](runbooks/bootstrap.md).
Nothing in this directory runs `apply` by itself.

## Trust boundaries, secrets and state

| Boundary | Account / project | OpenTofu root | Holds |
|---|---|---|---|
| Sensors (T1) | own provider accounts (Hetzner Cloud and Scaleway), nothing else in them | `tofu/roots/t1-sensors` | sensors only |
| Core (Z1, Z2, Z5) | own project | `tofu/roots/core` | farm nodes, twin hosts, fetch egress host, bastion, private network |
| Control plane (Z3) | own project | `tofu/roots/control-plane` | Kubernetes, evidence and backup buckets, administration DNS |
| Internal sensor (T3) | none (corporate hypervisor) | `tofu/roots/t3-internal-sensor` | first-boot document + corporate firewall request |

- Each root has its own remote state (S3-compatible bucket of its own account,
  `backend.hcl.example`) with **client-side state and plan encryption enforced**
  (`encryption` block, PBKDF2 + AES-GCM, passphrase from the secret store via
  `TF_VAR_state_passphrase`). A KMS key provider can replace the passphrase.
- Provider credentials are environment variables set by the operator's wrapper
  from the secret store, per boundary; never in a file.
- **Secrets are references.** Ansible reads them at run time with the
  `rsh_secret` lookup (`plugins/lookup/rsh_secret.py`: Vault/OpenBao KV v2, or a
  directory for tests); Kubernetes uses ExternalSecrets against a
  ClusterSecretStore; nothing secret is committed, and the policies reject
  literals.
- Secrets that unavoidably reach state: the T1 tunnel key in cloud-init user
  data (Scaleway stores user data in state). Hence enforced state encryption,
  and sensors are replaced rather than re-keyed in place. T3 keys never leave
  the VM.

## Tests and evidence

`deploy/validate.sh` on this machine (Docker 29, arm64, offline except the
one-time provider plugin and tool image downloads): **18 PASS, 0 FAIL, 2 SKIP**.

| Check | Result |
|---|---|
| zone model | 35 zones, 51 flows (110 zone pairs), 16 invariants hold |
| zone unit tests | 35 tests OK (`python3 -m unittest discover -s deploy/zones/tests`) |
| zone conformance | 11 generated artefacts permit only flows of the model, no drift |
| negative fixtures | 11 deliberately bad fixtures (`zones/tests/fixtures/bad-*.yaml`: model, nft, cloud, k8s), all caught |
| nft syntax | `nft -c` on the 6 generated host rulesets and the twin layer-2 guard |
| twin egress | in containers: without the ruleset the self-test **detects the leak** (the "internet" container receives 12 packets); with the generated `z2_twin_host.nft` + layer-2 guard loaded **and a deliberately wrong masquerade/accept-all table left in place**, all 13 checks pass, a twin asking for the outside address gets the fake internet, and the outside receives nothing |
| OpenTofu | `fmt -check`; `validate` of 4 roots and 14 modules; `tofu test` with mocked providers: 4 roots + 5 module suites pass (no credentials, no API) |
| Kubernetes | `kustomize build` dev (63 objects) and prod (66); `kubeconform -strict` against vendored schemas: all valid; `zonectl check-rendered`: NetworkPolicies conform, default deny per namespace, every workload in a zone |
| policies | `conftest verify` 25 tests; `conftest test` over rendered k8s, generated firewall rules, all `.tf`, Ansible data: no violation |
| shell / Python syntax, hadolint | pass |
| ansible-lint, role convergence | **SKIP**: need the 1 GB tools image and a 380 MB systemd target image, removed for disk space. Harness written (`ansible/tests/run-role-tests.sh`, molecule scenarios), **not run** |

## Verified and assumed

Verified here: everything in the table above. Not verified against any real
system: every provider behaviour (firewall semantics, private load balancer
annotation, CSI encryption parameters, VPC connector across projects, Kapsule
OIDC), every interface of RSHoney binaries that the roles and manifests call
(listed under requests below), and Ansible convergence on a real or container
host.

## Assumptions

- **Providers.** Hetzner Cloud (`hetznercloud/hcloud` 1.71.0) and Scaleway
  (`scaleway/scaleway` 2.94.1), chosen for the quality of their documentation
  and Terraform providers, both EU-headquartered with EU regions. This is a
  placeholder decision pending spike S6 (docs/08); their acceptable-use terms
  for honeypots have **not** been reviewed. Sensors use both (ASN diversity);
  core and control plane use Scaleway because its VPC connector may join
  projects (to verify) and its object storage has object lock in the provider.
- **Twin hosts need KVM.** Cloud VMs of both providers offer no nested
  virtualisation, so the modules' twin hosts only support rsh-twin's Docker
  driver. QEMU/Firecracker twins need bare metal (Scaleway Elastic Metal,
  Hetzner dedicated): not modelled.
- **Addresses.** Documentation ranges everywhere; `10.66.0.0/16` core,
  `10.77.0.0/22` twin networks (prod); `10.96/10.97` dev. Real values come from
  OpenTofu outputs into `zones/environments/<env>.yaml`.
- **Regions.** One farm region (`fr-par`), sensors in any EU location.
- **Sizing.** Instance types are variables without defaults
  (`type-placeholder` in tests). Starting point to validate in S6: farm 8 vCPU /
  32 GB + 200 GB data; twin host bare metal 16+ cores / 64 GB; egress and bastion
  2 vCPU / 4 GB; sensors 1–2 vCPU / 2 GB; Kubernetes 3 system + 3 data nodes.
- **Managed vs self-hosted data.** Managed Kubernetes (Kapsule) and managed
  object storage (with object lock); PostgreSQL via CloudNativePG, ClickHouse via
  the Altinity operator, NATS via its Helm chart — self-hosted in the cluster
  for portability and field-level control; operators installed separately.
- **Secret store** is Vault/OpenBao-compatible (KV v2, Kubernetes auth). SSO is
  an OIDC identity provider enforcing MFA. Administrators reach the bastion
  from a zero-trust gateway's egress addresses (`admin_clients`).

## Gaps and follow-ups

- Ansible roles were written but not converged (see SKIP above); run
  `ansible/tests/run-role-tests.sh` on a machine with ~2 GB of free disk.
- Interconnect between the core and control-plane projects relies on the
  Scaleway VPC connector working across projects (S6); the Hetzner modules have
  no equivalent (a WireGuard gateway pair would be needed).
- NATS is a connection point only (Helm values not rendered here); Envoy
  Gateway, CloudNativePG, Altinity, cert-manager, External Secrets and
  Sigstore policy-controller are installed separately (charts not pinned here).
- Image digests in the manifests are zero placeholders, replaced by the
  release pipeline; the pre-exposure checklist refuses them.
- Session recording on the bastion, two-person approval of exposure and egress
  changes, and the monthly kill-switch drill are process items
  ([runbooks/pre-exposure-checklist.md](runbooks/pre-exposure-checklist.md)).

## Requests to other owners

- **justfile / CI**: add a recipe and a job running `deploy/validate.sh --strict`
  (with Docker); optionally build `deploy/tools/ansible-tools.Dockerfile` in CI
  so ansible-lint and the role tests run there.
- **rsh-edge**: assumed `rsh-edge run --config`, `check-config`, `genkey PATH`
  (prints the public key) — present; also assumed: running as a non-root user
  with ambient `CAP_NET_RAW CAP_NET_ADMIN` and `privileges: {uid: null, gid: null}`
  skips the identity switch. Please confirm or add a flag.
- **rsh-farm**: needs a config file format (`farm.yaml`), a TUN interface it
  does not create (pre-created, owned by its user), the hub on udp/51820, the
  sensor configuration mirror on tcp/8443, and `drain` / `sessions --count`
  commands for rolling upgrades.
- **rsh-twin**: an agent binary (`rsh-twin-agent`) listening on tcp/7443 for the
  farm, using the pre-created bridges `rshtwN`; its containment probe should
  read `/run/rsh-twin/containment.json` (written by the self-test) and refuse
  to start twins unless `status` is `pass` and recent; `drain` / `sessions --count`.
- **rsh-fakenet**: a binary target; listeners on the bridge gateway addresses
  for redirected twin traffic (all ports, original port preserved); its fetch
  path through an HTTP CONNECT proxy (`Dialer` to `10.66.1.30:3128`).
- **rsh-api**: health endpoints (`/healthz`, `/readyz`), port 8080 for people
  and 8443 (mTLS) for farm nodes, and a check of the token's `amr`/`acr` for
  MFA in addition to the identity provider's policy.
- **docs/**: record the zone ids of `deploy/zones/zones.yaml` next to docs/07
  §2.1, and the Envoy Gateway control flow (`gateway-xds`) added to Z3.
