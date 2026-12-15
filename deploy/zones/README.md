# deploy/zones — the zone model as code

`zones.yaml` lists the zones of docs/07 §2.1 and **every** permitted flow;
`environments/<env>.yaml` gives their addresses. `zonectl.py` generates every
firewall artefact from them and, by a separate code path, reads every
artefact back and fails when a rule permits a flow the model does not list.

Python 3.11+ only. PyYAML is used to read when installed; otherwise the
bundled `miniyaml.py` (a strict YAML subset: no anchors, aliases or tags) reads
and writes. Generated YAML is always written by `miniyaml`, so output is
byte-identical everywhere.

## Model (`schema: rsh-zone-model/1`)

- `zones`: id → `doc` (Z0…Z5, CORP, OPS…), `kind`
  - `external` (internet, corp, admin_clients, ops_mirror, provider_metadata,
    idp, secret_store, ext_integrations, objstore, z3_kube_api, z4_lab),
  - `host` (has an `ansible_group`; gets an nftables ruleset and a provider
    firewall; `infra_exclude` removes infrastructure rules such as DHCP),
  - `hostnet` (`hosted_on` a host zone, matched by interface: decoys on
    `rshtun*`, twins and fake internet on `rshtw*`; `redirect_all` for the fake
    internet),
  - `k8s` (namespace + pod selector; `managed: false` for operators we do not
    deploy).
- `services`: name → protocol and ports.
- `flows`: `id`, `from`, `to` (one or a list), `service` (or `any`), `via`
  (`public`, `private`, `local`), `plane: decoy` for attacker traffic,
  `only_uid` (egress only for one local account), `exclude_reserved`,
  `purpose`, `ref`. Direction is the direction of initiation; replies ride
  connection tracking.
- `invariants`: 16 machine-checked statements (forbid pairs, allow-only lists,
  single admin path, no twin-to-twin, lab air gap…). A flow that violates one is
  refused by `check-model`.

## Commands

```sh
python3 deploy/zones/zonectl.py check-model           # model + invariants
python3 deploy/zones/zonectl.py generate [--env E]    # write every artefact
python3 deploy/zones/zonectl.py check [--env E]       # conformance + drift
python3 deploy/zones/zonectl.py check-file --env prod --kind nft --zone z1_farm FILE
python3 deploy/zones/zonectl.py check-rendered --env prod rendered.yaml   # kustomize output
python3 deploy/zones/zonectl.py check-fixture deploy/zones/tests/fixtures/bad-*.yaml   # exit 1 = all caught
python3 -m unittest discover -s deploy/zones/tests
```

## Generated artefacts

| Artefact | Consumer |
|---|---|
| `ansible/inventories/<env>/zone-rules/<zone>.nft` | role `base` (loaded as `/etc/nftables.d/50-rsh-zone.nft`; replaces only `table inet rsh_zone`) |
| `tofu/zone-rules/<env>.json` | module `tofu/modules/zone-rules` → provider firewall modules |
| `k8s/overlays/<env>/generated/networkpolicies.yaml` | Kustomize overlays (default deny per namespace + one policy per zone) |
| `tofu/roots/t3-internal-sensor/corp-firewall-request.<env>.json` | corporate network team (T3) |

Host rulesets: named sets per zone and address kind, policy drop on input,
forward and output, `flow:<id>` comments on every accept, guards
`guard:decoy-leak` (nothing sourced from a decoy leaves except through the
tunnel) and `guard:twin-egress` (everything a twin forwards is dropped and
counted), `redirect` of all twin TCP/UDP to the fake internet, `meta skuid`
for single-account egress.

## Checker

Independent of the generator: it tokenises nftables rules, maps each set back
to zones (verifying the set's elements equal the environment's addresses),
resolves CIDRs exactly to zones, maps NetworkPolicy selectors to zones, and
requires every permit to be covered by a flow with the right ports, direction,
account and destination exclusions. Infrastructure rules (loopback, stateful,
ND, DHCP client) are allowed verbatim only. The fixtures under `tests/fixtures/`
are deliberately bad (a model where Z3 initiates to the farm, a twin with an
internet flow, an SSH rule from the internet on a sensor, a twin forwarding to
the object store, a NetworkPolicy with open egress, a cloud firewall opening
SSH to the world, …); each declares the message expected and must be caught.

Known limits: the checker understands the rule shapes the generator emits
(and reasonable hand edits of them), not arbitrary nftables; provider
firewalls are checked from the generated JSON, not read back from a provider.
