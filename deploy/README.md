# deploy/ — standing the platform up, with containment enforced by infrastructure

Everything needed to build the platform reproducibly: the zone model of
[docs/07 §2.1](../docs/07-security-safety-legal.md#21-zones) as code, host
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
| [`runbooks/`](runbooks/) | Bootstrap, sensors, keys, kill switches, backup/restore, DR, upgrades, pre-exposure checklist, and one per incident of docs/07 §7 | this directory |
| [`compose/`](compose/README.md) | The whole platform on one host, with signed profiles; `check.py` proves a running stack through the API; `--profile monitoring` adds a Prometheus with the alert rules | this directory |
| [`k8s/base/monitoring/`](k8s/base/monitoring/rsh-alerts.rules.yaml) | Alert rules on containment, evidence, sensors, pipeline and platform health | this directory |
| [`tests/`](tests/) | Checks that run the real programs: configurations, systemd units, fetch proxy, alert rules, runbooks | this directory |
| [`tools/`](tools/) | Tool images: `nettest.Dockerfile` (30 MB, nft checks and the twin test), `ansible-tools.Dockerfile` (~1 GB, ansible-lint and role tests) with hash-locked Python requirements | this directory |
| `validate.sh` | Every offline check, one line each | this directory |
| `dev/`, `docker/` | Local development stack, demo and container images | this directory |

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

`config-render` renders every configuration shipped here (Ansible roles, the
sensor cloud-init document of `tofu/modules/sensor-cloudinit`, compose, the
dev demo and the k8s ConfigMaps) and has the binary that reads it parse it; it
also checks every command line and `RSH_*` variable against the binaries.
`config-render` and `runbooks` run the platform's own binaries. Set
`RSH_BIN_DIR` to a cargo `target/debug` directory that has them; without it they
are built (`tests/bins.sh`). `config-render` runs them in a Linux container:
elsewhere, set `RSH_BIN_DIR` to Linux builds and `RSH_HOST_BIN_DIR` to local
ones (`runbooks` runs those; `config-render` needs `rsh-edge` and `rsh-api` of
them). `twin-egress` and `role-convergence` start
privileged containers, and `role-convergence` mounts the Docker socket:
`RSH_DEPLOY_NO_PRIVILEGED=1` skips both on a machine where that is not
acceptable. CI runs `twin-egress`. `role-convergence` needs two local images
(`tools/ansible-tools.Dockerfile`, `ansible/tests/target.Dockerfile`); CI does
not build the second, and a `--strict` run leaves the check out.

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
- Secrets that unavoidably reach state: the T1 tunnel key and node token in
  cloud-init user data (Scaleway stores user data in state). Hence enforced state encryption,
  and sensors are replaced rather than re-keyed in place. T3 keys never leave
  the VM.

## Tests and evidence

On 23 December 2026, macOS arm64 with Docker Desktop, one run of all checks:
**27 PASS, 0 FAIL, 1 SKIP** (`docker-daemon`: no `dockerd`), `twin-egress` and
`role-convergence` included. `config-render` ran with Linux binaries of this
checkout, `runbooks` with this machine's (20 runbooks, 141 commands, routes and
alerts). The single-host deployment was started from nothing and checked through
its API ([compose/README](compose/README.md#verified)), and `dev/demo/demo.sh
e2e` passed ([dev/README](dev/README.md)).

`role-convergence` converges each of the six roles twice in a privileged
container that stands in for a host, on the Docker host's kernel. Its first runs
dropped Docker Desktop's amd64 emulation for every container on the machine
(`systemd-binfmt` in the test image). The image now masks the units that act on
that kernel; runs since left the registered emulators and the sampled kernel
settings as they were. Rebuild the image after changing it, and think twice
where others share the Docker host.

The table below is the run of 22 December on x86_64.

`deploy/validate.sh` on an x86_64 machine (22 December 2026, binaries built from
this checkout, `RSH_DEPLOY_NO_PRIVILEGED=1`): **24 PASS, 0 FAIL, 2 SKIP**. The
skips are the two checks that start privileged containers.

| Check | Result |
|---|---|
| zone model | 35 zones, 51 flows (110 zone pairs), 16 invariants hold |
| zone unit tests | 35 tests OK (`python3 -m unittest discover -s deploy/zones/tests`) |
| zone conformance | 11 generated artefacts permit only flows of the model, no drift |
| negative fixtures | the deliberately bad fixtures (`zones/tests/fixtures/bad-*`: model, nft, cloud, k8s), all caught |
| nft syntax | `nft -c` on the generated host rulesets and the twin layer-2 guard |
| twin egress | **SKIP** with `RSH_DEPLOY_NO_PRIVILEGED=1` (privileged container). It passed in one earlier run on the same machine: without the ruleset the self-test detects the leak, with `z2_twin_host.nft` and the layer-2 guard it passes while a wrong masquerade table is left in place |
| OpenTofu | `fmt -check`; `validate` of 4 roots and 14 modules; `tofu test` with mocked providers: 4 root and 5 module suites |
| Kubernetes | `kustomize build` dev (71 objects) and prod (74); `kubeconform -strict` against vendored schemas; `zonectl check-rendered`: NetworkPolicies conform, default deny per namespace, every workload in a zone |
| policies | `conftest verify` (25 tests); `conftest test` over rendered k8s, firewall rules, `.tf` and Ansible data: no violation |
| shell / Python syntax, hadolint | pass |
| rendered configuration | farm and sensor roles (two variants each), sensor cloud-init (T1 and T3), compose, dev demo, k8s ConfigMaps: each parsed by `rsh-farm --check`, `rsh-edge check-config`, `rsh-api --check` or `rsh-workers --check --offline`; 16 command lines and their `RSH_*` variables against the binaries; log and core-dump limits |
| systemd units | `systemd-analyze verify` of 8 rendered units; `security --offline=yes`: rsh-edge 2.0, rsh-farm 1.7, rsh-node-relay 1.2 |
| Docker daemon | `dockerd --validate` of the twin hosts' `daemon.json` |
| fetch proxy | tinyproxy and nftables in a container: 38 cases (allowed ports, refused reserved, private, metadata and own addresses, IPv6 and the IPv6 forms of IPv4 addresses) |
| alert rules | 28 rules: `promtool check` and `test`; 34 metric names found in the crates |
| runbooks | 19 runbooks, 108 commands, routes, files and alerts exist |
| ansible-lint | syntax check and production profile: pass |
| role convergence | **SKIP** with `RSH_DEPLOY_NO_PRIVILEGED=1` (privileged containers and the Docker socket). The molecule scenarios and `ansible/tests/run-role-tests.sh` have **not been run** on it |

Outside `validate.sh`, once: the farm's NATS permissions against `nats-server`
2.15.3 with `compose/config/nats.conf`, through `rsh-bus` with the farm's user
(state bucket put, get, compare-and-set, delete; publishing an event with its
acknowledgement; other buckets, stream management and other subjects refused).

## Verified and assumed

Verified here: everything in the table above, the NATS permissions and the
Ansible roles on stand-in containers, and on one machine the compose stack: capture, a kill switch end to
end, signed profiles and the farm's egress block. Not verified against any real
system: every provider behaviour (firewall semantics, private load balancer
annotation, CSI encryption parameters, VPC connector across projects, Kapsule
OIDC); Ansible on a real host; the compose stack on a Linux host; the k8s
manifests running; a sensor talking to a farm and control plane deployed here;
alert delivery.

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

- **Alerts are evaluated, not delivered.** No Alertmanager or notification
  channel is configured. In k8s the rules are a ConfigMap (`rsh-alert-rules`,
  namespace `monitoring`) for a Prometheus that is not ours to mount.
- **Farm and sensor hosts are not scraped.** Host metrics must be pushed to the
  intake (Z3 never scrapes Z0–Z2) and no role installs an agent that does, so in
  production the farm's rules have no data. They have it in compose.
- **rsh-api's metrics** need an API key with `admin.manage`; neither compose nor
  k8s scrapes them with one.
- **No alert** for a kill switch that was not acknowledged, a sensor that went
  dark, or a signing key or sensor certificate nearing expiry: nothing exports
  them. Certificate expiry needs a blackbox exporter.
- No role installs rsh-api or rsh-workers on hosts (they run in compose or k8s).
- Twin hosts run no agent yet, so no twin is placed on them; the gateway image
  (`crates/rsh-twin/gateway/build.sh`) is built by hand on a host that runs
  Docker twins.
- The zone model has no flow from the farm to the fetch egress proxy; set
  `farm_fetch_proxy` only after adding one.
- Interconnect between the core and control-plane projects relies on the
  Scaleway VPC connector working across projects (S6); the Hetzner modules have
  no equivalent (a WireGuard gateway pair would be needed).
- NATS is a connection point only in k8s (Helm values not rendered here); Envoy
  Gateway, CloudNativePG, Altinity, cert-manager, External Secrets and
  Sigstore policy-controller are installed separately (charts not pinned here).
- Image digests in the manifests are zero placeholders, replaced by the
  release pipeline; the pre-exposure checklist refuses them.
- Session recording on the bastion, two-person approval of exposure and egress
  changes, and the monthly kill-switch drill are process items
  ([runbooks/pre-exposure-checklist.md](runbooks/pre-exposure-checklist.md)).

## Requests to other owners

- **rsh-farm**: open the `bus_kv` state bucket lazily, so that a farm restart during a bus
  outage still starts its decoys (docs/01: decoys keep running); a drain
  command with its own deadline (node state `draining` cuts sessions at once).
- **rsh-api**: a metrics listener or permission that is not `admin.manage`;
  check the token's `amr`/`acr` for MFA besides the identity provider's policy.
- **rsh-edge / rsh-api**: export the sensor's dark state and kill list age.
- **rsh-fakenet**: the binary that listens for twin traffic on twin hosts.
- **rsh-twin**: `rsh-twin-agent` (tcp/7443, the pre-created bridges `rshtwN`,
  `/run/rsh-twin/containment.json` read before a twin starts).
- **docs/**: record the zone ids of `deploy/zones/zones.yaml` next to docs/07
  §2.1, and the Envoy Gateway control flow (`gateway-xds`) added to Z3.
