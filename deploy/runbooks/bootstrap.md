# Bootstrap order

Each step depends only on the ones before. Stop at the first failure.

1. **Decide and record** (two people): providers and accounts per boundary
   (sensors, core, control plane — separate payment and registrant details for
   the sensors account, docs/07 §5.1), regions, address plan, DNS names.
   Fill `deploy/zones/environments/<env>.yaml` with planned private ranges.
2. **Secret store**: create the paths referenced by the roles, roots and
   ExternalSecrets (`sensors/*`, `farm/*`, `hosts/*`, `pki/*`, `control/*`,
   `data/*`, `tofu/<boundary>/state-passphrase`). Generate the CAs (internal,
   log, sensor, farm), the SSH user CA (short-lived certificates issued after
   SSO + MFA), the state passphrases (≥ 32 random characters).
3. **State buckets**: one bucket per boundary, in that boundary's account, with
   versioning and object lock (GOVERNANCE, 35 days); write `backend.hcl` per root
   (from `backend.hcl.example`, not committed).
4. **Validate offline**: `deploy/validate.sh --strict` must pass.
5. **Control plane** (`tofu/roots/control-plane`): plan, review, apply. Record
   `vpc_id`; get the kubeconfig through the bastion only later (ACL).
6. **Core** (`tofu/roots/core`, `control_plane_vpc_id` set): plan, review,
   apply. Copy the host addresses from the outputs into
   `zones/environments/<env>.yaml`, then `zonectl.py generate && zonectl.py check`,
   commit, re-plan (provider firewalls now carry the real addresses), apply.
7. **Bastion first**: converge it from an admin workstation through the
   provider console's one-time path, then disable that path; from now on
   everything runs on the bastion:
   `ansible-playbook playbooks/site.yml --limit bastion --check --diff`, then without `--check`.
8. **Fetch egress, twin hosts, farm**: `ansible-playbook playbooks/site.yml --limit fetch_proxy,twin_host,farm`
   (check first). The twin hosts run the egress self-test during the play; the
   play fails if anything leaves a twin network.
9. **Cluster add-ons** (pinned versions): Cilium policy enforcement, External
   Secrets, cert-manager, Envoy Gateway, CloudNativePG, Altinity operator, NATS
   chart, Sigstore policy-controller. Then `kustomize build overlays/<env> | kubectl apply -f -`
   with digests filled by the release pipeline.
10. **Sensor images**: `playbooks/sensor-image.yml` on a build VM per provider;
    snapshot; record image ids.
11. **Sensors**: [add-sensor.md](add-sensor.md). Decoys stay dark until the
    [pre-exposure checklist](pre-exposure-checklist.md) is signed.
12. **Drill**: run [kill-switches.md](kill-switches.md) once end to end and record
    the measured times.
