# deploy/k8s — control plane (Z3) on Kubernetes

`base/` + overlays `dev/` and `prod/` (Kustomize 5.8). Each overlay includes
`generated/networkpolicies.yaml`, written by `deploy/zones/zonectl.py generate`
(default deny per namespace and one policy per zone; never edit by hand).

| Namespace | Zone(s) | Content |
|---|---|---|
| `rsh-gateway` | z3_gateway | Envoy Gateway proxies (gateway-namespace mode), Gateway, PROXY-protocol policy, TLS certificate |
| `rsh-control` | z3_sso, z3_console, z3_api | oauth2-proxy (SSO; the IdP enforces MFA), console, rsh-api |
| `rsh-workers` | z3_workers | rsh-workers |
| `rsh-data` | z3_intake, z3_nats, z3_postgres, z3_clickhouse(_keeper) | host telemetry intake (OpenTelemetry Collector), CloudNativePG cluster + daily backup, ClickHouse + Keeper; NATS from its Helm chart ([base/data/nats.md](base/data/nats.md)) |

Every namespace enforces the **restricted** Pod Security level and opts into
signature verification. Every pod: non-root, read-only root filesystem, all
capabilities dropped, no privilege escalation, RuntimeDefault seccomp, no
service-account token, requests and limits, probes, PodDisruptionBudget,
topology spread. Secrets are ExternalSecrets (ClusterSecretStore
`rsh-secret-store`); volumes use the `rsh-encrypted` StorageClass; images are
referenced by digest (zero placeholders until the release pipeline fills the
overlay's `images:`), and the Sigstore `ClusterImagePolicy` requires the
release workflow's keyless signature for RSHoney images.

The console and API are reached only through the bastion's TCP relay →
gateway (TLS) → oauth2-proxy (SSO + MFA) → console / API. Farm nodes and hosts
reach `rsh-api` (8443), the intake (6514, 4317) and NATS (4222) through internal
load balancers on the private addresses of the environment file, with
`externalTrafficPolicy: Local` so the NetworkPolicies see their addresses.

**Events store.** One ClickHouse server ([base/data/clickhouse.yaml](base/data/clickhouse.yaml)):
the store creates plain `MergeTree` tables, which replicas do not copy, so two
servers would each hold part of the events and the retention pass would delete
from one only. Back it up; it is not highly available. Its two accounts
(`rsh_api`, `rsh_workers`) hold the grants of
[rsh-api's README](../../crates/rsh-api/README.md) and nothing else, with
passwords from `data/clickhouse/api` and `data/clickhouse/workers`. An
administrator creates the database once (`CREATE DATABASE IF NOT EXISTS rsh`)
before the first `rsh-api --migrate`.

**Upgrades of rsh-api.** Stop every replica of the old version before
`rsh-api --migrate`: one still running puts its delete rules back. Hosts of API
replicas need synchronised clocks (NTP): the retention pass takes a lease dated
by each host's clock.

Installed separately (assumed, versions to pin at install): Envoy Gateway,
cert-manager, External Secrets Operator, CloudNativePG, Altinity ClickHouse
operator, NATS chart, Sigstore policy-controller, a CNI that enforces
NetworkPolicy (Cilium on Kapsule).

**Development cluster** (`overlays/dev`): one replica each; the cluster must
provide a StorageClass named `rsh-encrypted` and the operators above.

Validation: `deploy/validate.sh k8s-render k8s-schemas k8s-zone-conformance policy-k8s`.
`schemas/` holds the JSON schemas used offline by kubeconform (Kubernetes
1.34 standalone-strict from yannh/kubernetes-json-schema; CRDs from
datreeio/CRDs-catalog, retrieved 2026-12-15).

ASSUMED, not verified: health paths and ports of rsh-api, console and
rsh-workers; the Scaleway private load-balancer annotation and CSI encryption
parameters; Kapsule API reachable from the bastion over the private network
(zone `z3_kube_api` 10.66.2.1).
