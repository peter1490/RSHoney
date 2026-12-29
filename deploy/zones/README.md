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
    provider_resolver, idp, secret_store, ext_integrations, objstore,
    z3_kube_api, z4_lab),
  - `host` (has an `ansible_group`; gets an nftables ruleset and a provider
    firewall; `infra_exclude` removes infrastructure rules such as DHCP),
  - `hostnet` (`hosted_on` a host zone, matched by interface: decoys on
    `rshtun*`, twins and fake internet on `rshtw*`; `redirect_all` for the fake
    internet; the twin slots `z2_slot` and `z2_slot_fakenet`, whose `slot: guest`
    or `host` says that the environment places them),
  - `k8s` (namespace + pod selector; `managed: false` for operators we do not
    deploy).
- `services`: name → protocol and ports.
- `flows`: `id`, `from`, `to` (one or a list), `service` (or `any`), `via`
  (`public`, `private`, `local`), `plane: decoy` for attacker traffic,
  `only_uid` (egress only for one local account), `exclude_reserved`,
  `purpose`, `ref`. Direction is the direction of initiation; replies ride
  connection tracking.
- `invariants`: 20 machine-checked statements (forbid pairs, allow-only lists,
  single admin path, no twin-to-twin, lab air gap…). A flow that violates one is
  refused by `check-model`.

## Environments

| Environment | What it is | Artefacts |
|---|---|---|
| `prod` | the first plan: separate farm, twin host (Docker twins), egress, bastion | nft, cloud, k8s, corp |
| `dev` | a disposable cluster plus lab VMs | cloud, k8s |
| `gcp` | one Compute Engine VM with farm and Firecracker twins (`runbooks/gcp.md`) | nft, cloud |

Two optional keys of an environment:

- `twin_slots: { host: z1_farm, count: 4, range: 10.99.0.0/16 }` — the network
  slots of [`deploy/twinhost`](../twinhost/README.md) are on that host (`z1_farm`
  or `z2_twin_host`). The slot zones' addresses are derived (`10.99.<i>.2` the
  twin, `10.99.<i>.1` the listeners), and only that host's ruleset changes:
  - from `rshtw*`: TCP 19000 and UDP 19053 to `10.99.<i>.1`, then a counted drop
    (`guard:twin-input`) that comes before every other rule of the chain;
  - forwarding from `rshtw*`: the counted drop (`guard:twin-egress`), right after
    the replies to what the host opened;
  - to `10.99.<i>.2`: TCP 22 (the images' service port) from the host itself
    (the relay, health probes), and from a farm on another machine.
  The redirect of a twin's traffic is `twin-net.sh`'s own table, not this
  ruleset. `count` and `range` must be `SLOTS` and `RANGE` of `twin-net.conf`,
  and the slots' prefix `rshtw`. Without the key, nothing about slots is
  generated.
- `provider_firewall: all_interfaces` — the provider firewall also filters the
  private network (Google Compute Engine), so the cloud JSON lists the private
  flows between hosts too. Flows of a host-local network are not in it. The
  default, `public_interfaces`, leaves private traffic to the hosts.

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
tunnel), `guard:twin-egress` (everything a twin forwards is dropped and counted)
and, on a slot host, `guard:twin-input`; `redirect` of a bridge twin's TCP/UDP
to the fake internet, `meta skuid` for single-account egress.

## Checker

Independent of the generator: it tokenises nftables rules, maps each set back
to zones (verifying the set's elements equal the environment's addresses),
resolves CIDRs exactly to zones, maps NetworkPolicy selectors to zones, and
requires every permit to be covered by a flow with the right ports, direction,
account and destination exclusions. Infrastructure rules (loopback, stateful,
ND, DHCP client) are allowed verbatim only. On a slot host both guards must be
present, and only slot rules and the replies may come before them; a flow to a
twin counts only as the environment places the slots. The fixtures under `tests/fixtures/`
are deliberately bad (a model where Z3 initiates to the farm, a twin with an
internet flow, an SSH rule from the internet on a sensor, a twin forwarding to
the object store, a twin reaching another slot, the metadata address or the
farm's sshd, a NetworkPolicy with open egress, a cloud firewall opening SSH to
the world, …); each declares the message expected and must be caught.

Known limits: the checker understands the rule shapes the generator emits
(and reasonable hand edits of them), not arbitrary nftables; provider
firewalls are checked from the generated JSON, not read back from a provider.
A separate slot host behind a provider that filters private traffic would need a
route to `10.99.0.0/16` and provider rules for it, which are not generated. A
farm with slots has no flow to the fetch egress host, so a twin's downloads are
not fetched. The prefix `rshtw` and the service port 22 are fixed in
`zones.yaml`.

Known gap, the provider's resolver: every account of a host may query it
(`ops-resolver-dns`), the farm's included, and it answers for public names. Data
can leave in those queries, which no rule here reads. An owner rule
(`only_uid`) does not close it: the farm needs that resolver for the names of
the control plane, the bus and the object store (on Google Compute Engine it is
all there is), and so does apt, under its own account. Where a local stub
answers, the query to the provider is the stub's, whoever asked.
