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
| [`ansible/`](ansible/README.md) | Roles `base`, `sensor`, `farm`, `twin_slots`, `twin_host`, `fetch_proxy`, `bastion`; inventories; playbooks (site, sensor image, kill switch, rolling upgrade, twin self-test); container tests | this directory |
| [`tofu/`](tofu/README.md) | Provider-neutral module contract, Hetzner Cloud, Scaleway and Google Cloud implementations, roots per trust boundary, lock files, `tofu test` with mocked providers | this directory |
| [`k8s/`](k8s/README.md) | Kustomize base and `dev`/`prod` overlays for Z3 (API, console, SSO, workers, intake, data-store connection points), vendored schemas | this directory |
| [`policy/`](policy/README.md) | conftest (Rego) project rules over Kubernetes, OpenTofu, Ansible and generated firewall rules, with unit tests | this directory |
| [`runbooks/`](runbooks/) | Bootstrap, sensors, keys, one section per alert rule and per kill switch, backup/restore, DR, upgrades and rollback, pre-exposure checklist, and one per incident of docs/07 §7 | this directory |
| [`compose/`](compose/README.md) | The whole platform on one host, with signed profiles; `check.py` proves a running stack through the API; `--profile monitoring` adds a Prometheus with the alert rules | this directory |
| [`k8s/base/monitoring/`](k8s/base/monitoring/rsh-alerts.rules.yaml) | Alert rules on containment, evidence, sensors, pipeline and platform health, and the Grafana dashboards of every exported metric (`dashboards/`, written by `tools/dashboards.py`) | this directory |
| [`backup/`](backup/rsh-backup.sh) | Backup, verification and restore of the four stores and the key volumes of a single host | this directory |
| [`tests/`](tests/) | Checks that run the real programs: configurations, systemd units, fetch proxy, farm guard, ruleset drift, alert rules and dashboards, runbooks, backup and restore | this directory |
| [`tools/`](tools/) | Tool images: `nettest.Dockerfile` (30 MB, nft, guard and twin checks), `ansible-tools.Dockerfile` (~1 GB, ansible-lint and role tests) with hash-locked Python requirements; `nft-drift.sh`, `dashboards.py`, `nats-accounts.py` | this directory |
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
`config-render`, `runbooks` and `seed-job` run the platform's own binaries. Set
`RSH_BIN_DIR` to a cargo `target/debug` directory that has them; without it they
are built (`tests/bins.sh`). `config-render` runs them in a Linux container:
elsewhere, set `RSH_BIN_DIR` to Linux builds and `RSH_HOST_BIN_DIR` to local
ones (`runbooks` runs those; `config-render` needs `rsh-edge` and `rsh-api` of
them). `twin-egress` and `role-convergence` start
privileged containers, `nft-drift` and `farm-guard` add `SYS_ADMIN` to one, and
`role-convergence` mounts the Docker socket: `RSH_DEPLOY_NO_PRIVILEGED=1` skips
all four on a machine where that is not acceptable. CI runs `twin-egress`.
`twin-slots` (`tests/twin-slots/`) loads the zone ruleset of a farm with twin
slots, and of a separate slot host, beside `deploy/twinhost/twin-net.sh` in
network namespaces; it needs root on Linux (the KVM VM of `lab/kvm`), and a
`--strict` run leaves it out.
`role-convergence` needs two local images (`tools/ansible-tools.Dockerfile`,
`ansible/tests/target.Dockerfile`) and `backup-restore` the store images of
`dev/compose.yaml` and several gigabytes of memory; a `--strict` run leaves both
out. Where containers have no direct access to the provider registry and the
package mirrors, give `validate.sh` a proxy with `RSH_DEPLOY_HTTPS_PROXY`: the
containers that run `tofu` and every image build of the checks get it
(`tests/build-proxy.sh`; give `tofu init` its CA with `RSH_DEPLOY_CA_BUNDLE`).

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

On Google Cloud ([runbooks/gcp.md](runbooks/gcp.md)) the boundaries are
`tofu/roots/t1-sensors-gcp` and `tofu/roots/core-gcp` (one VM that is the farm
node with its Firecracker twins, and the bastion); the control plane is then a
Kubernetes machine of the owner's, which no root here builds.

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

On 24 December 2026, Linux x86_64 (kernel 6.18 with IPv6 off, cgroup v1, Docker
Engine 29.10.1, `iptables` over `nftables`, userland proxy on),
`deploy/validate.sh --strict` with debug binaries of this checkout: **30 PASS,
0 FAIL, 1 SKIP**, so the strict run exits 1 on that machine. The skip is the
IPv6 half of `fetch-proxy`. The two checks `--strict` leaves out were run on
their own (last two rows).

| Check | Result |
|---|---|
| zone model, unit tests, conformance, negative fixtures | 35 zones, 51 flows (110 zone pairs), 16 invariants; 35 tests; 11 generated artefacts without drift; every bad fixture caught |
| nft syntax | `nft -c` on the generated host rulesets and the twin layer-2 guard |
| nft drift | `tools/nft-drift.sh` on 6 rulesets: as installed, a rule added or removed by hand, counters moving |
| farm guard | `compose/bootstrap/guard.sh` between a bridge, a published port and clients in namespaces: the farm cannot reach out or the host, the client's address is kept, a flushed table comes back |
| twin egress | without the ruleset the self-test detects the leak; with `z2_twin_host.nft` and the layer-2 guard it passes beside a wrong masquerade table. A test without Docker checks that the self-test reads a loaded ruleset however `nft` writes it |
| OpenTofu | `fmt -check`; `validate` and `tofu test` with mocked providers |
| Kubernetes | `kustomize build` dev (75 objects) and prod (78); `kubeconform -strict`; `zonectl check-rendered` |
| policies | `conftest verify` (25 tests) and `conftest test` over k8s, firewall rules, `.tf` and Ansible data |
| shell and Python syntax, hadolint | pass |
| rendered configuration | parsed by the real binaries; 18 command lines and their `RSH_*` variables |
| systemd units, Docker daemon | `systemd-analyze verify`; exposure rsh-edge 2.0, rsh-farm 1.7, rsh-node-relay 1.2; `dockerd --validate` |
| fetch proxy | **SKIP** of 10 IPv6 cases (the kernel has `ipv6.disable=1`), the 34 others pass. All 44 passed once by hand in a QEMU virtual machine with Debian's 6.12 kernel, which has IPv6 |
| alert rules and dashboards | 45 alerts with `promtool check` and `test`; 50 metric names found in the crates; all 300 exported metric families are on a dashboard (`tests/monitoring/`) |
| runbooks | 21 runbooks; 254 commands, scripts, routes, paths and alerts exist, unknown command names and programs that the distroless images lack are reported, and the checker finds each of 13 planted mistakes |
| NATS permissions | a farm node's credential against a real `nats-server` |
| ansible-lint, kill switch | production profile; `playbooks/kill-switch.yml` in a container |
| role convergence | the six roles, one at a time: converged twice, idempotent, verified, on stand-in containers |
| backup and restore | `tests/backup/run.sh`, on the stores of `dev/compose.yaml` and on those of `compose/compose.yaml` with its key volumes (there also as an unprivileged user of the `docker` group): every volume destroyed, restored and equal; changed, restored over, and equal again; a backup that fails or is terminated restarts what it stopped and leaves nothing half done; a restore never replaces a farm volume that holds something and always leaves the farm stopped, also when it fails part way and when that volume was made by hand, without compose's labels; a farm that mounts no volume is refused. The farm, the API and the workers are stand-ins |
| `seed` job | `compose/bootstrap/seed.sh` against the real `rsh-api` on in-memory stores (`tests/seed/`): it succeeds with a decoy, sensor or global kill switch engaged and nothing stopped comes back; a twin-farm switch does not hold the fleet definition back |
| image builds | given the proxy of `RSH_DEPLOY_HTTPS_PROXY` (`tests/build-proxy/`) |
| signing-key rotation | the single-host commands of `runbooks/rotate-keys.md`, run as written against `compose/compose.yaml` with stand-in images (`tests/rotate-bundle-key/`): the old key is trusted until the farm restarts, the new one after |

Outside `validate.sh`, once: the farm's NATS permissions against `nats-server`
2.15.3 with `compose/config/nats.conf`, through `rsh-bus` with the farm's user
(state bucket put, get, compare-and-set, delete; publishing an event with its
acknowledgement; other buckets, stream management and other subjects refused).

## Verified and assumed

Verified here: everything in the table above, the NATS permissions and the
Ansible roles on stand-in containers; role `farm` with twin slots applied to a
systemd-nspawn machine with `/dev/kvm` on arm64 (slots, agent, containment,
reboot; a stand-in image, no control plane, no twin started); on one Docker Desktop machine the whole
compose stack (capture, a kill switch end to end, signed profiles and the
farm's egress block), and on one Linux host the parts of it that need no
RSHoney image ([compose/README](compose/README.md#verified)). Not verified
against any real system: every provider behaviour (firewall semantics, private
load balancer annotation, CSI encryption parameters, VPC connector across
projects, Kapsule OIDC); Ansible on a real host; the whole compose stack on a
Linux host; the k8s manifests running; a sensor talking to a farm and control
plane deployed here; alert delivery; the farm's metrics scraped from a running
farm (`rsh-api` and `rsh-workers` were scraped once, with in-memory stores).

## Assumptions

- **Providers.** Hetzner Cloud (`hetznercloud/hcloud` 1.71.0) and Scaleway
  (`scaleway/scaleway` 2.94.1), chosen for the quality of their documentation
  and Terraform providers, both EU-headquartered with EU regions. This is a
  placeholder decision pending spike S6 (docs/08); their acceptable-use terms
  for honeypots have **not** been reviewed. Sensors use both (ASN diversity);
  core and control plane use Scaleway because its VPC connector may join
  projects (to verify) and its object storage has object lock in the provider.
- **Twin hosts need KVM.** Cloud VMs of Hetzner and Scaleway offer no nested
  virtualisation, so their modules' twin hosts only support rsh-twin's Docker
  driver; QEMU/Firecracker twins need bare metal there (Scaleway Elastic Metal,
  Hetzner dedicated): not modelled. Compute Engine offers it on some machine
  types: `core-gcp` runs Firecracker twins on the farm VM, which departs from
  docs/07 §2.3 ([runbooks/gcp.md](runbooks/gcp.md)).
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

- **Twins share the farm's VM** in the Google Cloud form: a separate slot host
  needs a driver the farm can reach over the network (the agent listens on a
  local socket), and on Compute Engine also routes and rules the modules do not
  make. A farm with slots has no flow to the fetch egress host.
- **No role sets up LUKS**: the Hetzner and Scaleway modules label their data
  volumes for it, and a Google data disk has only Compute Engine's encryption at
  rest.
- **No NetworkPolicy is generated for the `gcp` environment**: the control
  plane's firewall is set by hand ([runbooks/gcp.md](runbooks/gcp.md)).

- **A restored control plane releases what its backup does not hold** once it has
  numbered its kill list past a node's: rsh-api signs past a node that reports a
  newer list, without an approval. `rsh-backup.sh restore` therefore always
  leaves the farm stopped; elsewhere the runbooks stop what the nodes hold with
  the infrastructure switches first. A real farm's restore and the emergency
  key rotation were not run with the platform up.
- **While a kill switch is engaged, `seed` applies no fleet definition** (any
  switch but a session or twin-farm one), so a changed template or `.env` value
  of the fleet waits for the release and another `up`.
- **Alerts are evaluated, not delivered.** No Alertmanager or notification
  channel is configured. In k8s the rules are a ConfigMap (`rsh-alert-rules`,
  namespace `monitoring`) for a Prometheus that is not ours to mount, and the
  dashboards one (`rsh-grafana-dashboards`) for a Grafana that is not ours.
- **Farm and sensor hosts are not scraped.** Host metrics must be pushed to the
  intake (Z3 never scrapes Z0–Z2) and no role installs an agent that does, so in
  production the farm's rules have no data. They have it in compose.
- **rsh-api's metrics** need an API key with `admin.manage`; neither compose nor
  k8s scrapes them with one.
- **No alert** for a sensor that went dark or a signing key or sensor
  certificate nearing expiry: nothing exports them (`rsh-edge` has no metrics).
  Certificate expiry needs a blackbox exporter.
- **Docker twins and the twin hosts' layer-2 guard do not fit together.** The
  guard drops every frame forwarded between bridge ports
  (`ansible/roles/twin_host/files/60-rsh-twin-l2.nft`), and `rsh-twin`'s Docker
  driver needs forwarding inside each twin's own network. `twin_host_drivers`
  defaults to `qemu`; the cloud twin hosts of `tofu` only support Docker.
- **Backups are taken by hand.** `backup/rsh-backup.sh` is for a single host;
  nothing schedules it, and the cluster's stores are backed up by their
  operators ([runbooks/backup-restore.md](runbooks/backup-restore.md)).
- **A key volume made by hand is not found.** `rsh-backup.sh` looks the volumes
  other than `farm-state` up by compose's labels: `backup` then fails, and
  `restore` fails part way, with the farm already left stopped.
- **A restart brings paused decoys back.** `compose/bootstrap/seed.sh` sets
  every decoy `active` at each `up`, unless a kill switch is engaged (it then
  leaves the fleet as it is); kill switches stay. After a restore they have to
  be paused again
  ([runbooks/backup-restore.md](runbooks/backup-restore.md)).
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
- **rsh-twin**: `rsh-twin-agent` for twins on another machine than the farm (tcp/7443; the
  one there is listens on a Unix socket, for Firecracker twins beside the farm), and
  `/run/rsh-twin/containment.json` read before a twin starts; a Docker driver
  that works behind the twin hosts' layer-2 guard, or a decision to relax it.
- **deploy/dev/init**: its ClickHouse README says the SQL runs against
  `CLICKHOUSE_DB`; the image runs it without a database, so it lands in `default`.
- **docs/**: record the zone ids of `deploy/zones/zones.yaml` next to docs/07
  §2.1, and the Envoy Gateway control flow (`gateway-xds`) added to Z3.
