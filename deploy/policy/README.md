# deploy/policy — project rules (conftest / Rego v1)

| Package | Input | Rules |
|---|---|---|
| `rsh.k8s` | rendered manifests | no privileged pod, host namespaces, privilege escalation or added capability; read-only root, non-root, seccomp, no token automount, requests/limits, probes; images pinned by digest everywhere (operator CRs included); no Secret objects, literal secret env values or key material; only the encrypted storage class, no hostPath; no NodePort, load balancers internal on private addresses; no `0.0.0.0/0` egress in NetworkPolicies; restricted Pod Security on namespaces |
| `rsh.zonerules` | `tofu/zone-rules/*.json` | no management port open to the internet; only sensors take traffic from the whole internet, decoy plane only; `0.0.0.0/0` egress only on the fetch egress host, 80/443, narrowed on host; default drop both ways |
| `rsh.tofu` | `*.tf` (hcl2) | no literal open CIDR (rules come from the zone model); no static firewall rule; drop defaults; a stated encryption at rest for volumes (LUKS label, Compute Engine's own on Google, or a customer key), object lock on buckets; no SSH keys on servers; private Kubernetes nodes, API ACL; no literal secret, secret variables sensitive without default; exact provider pins and enforced state/plan encryption in roots |
| `rsh.ansible` | inventories, role defaults, tests (`--combine`) | no literal secrets or key material; no `0.0.0.0/0`; TLS verification never disabled; sensors run no sshd; explicit SSH forwarding destinations |

```sh
deploy/validate.sh policy-unit-tests policy-k8s policy-zonerules policy-tofu policy-ansible
```
