# NATS (zone z3_nats) — connection point

NATS is installed from the official Helm chart (pinned chart version and image
digest in the release values, not rendered by Kustomize). The zone model and
the generated NetworkPolicy select its pods by `app.kubernetes.io/name: nats`
in `rsh-data`. Requirements on that installation:

- TLS on 4222 for clients and 6222 for routes (flows `farm-events`,
  `api-nats`, `nats-cluster`); the prod overlay's internal load balancer
  10.66.3.10 fronts 4222 for the farm with `externalTrafficPolicy: Local`.
- Decentralised auth (operator/account JWTs). The farm's user can only
  publish on `rsh.events.>` and `rsh.heartbeat.>` and subscribe to nothing:
  write-only credentials (role `farm`, `farm_bus_creds_ref`).
- Platform users (`rsh-api`, `rsh-workers`, `rsh-intake`) get their own
  users; credentials are ExternalSecrets from the secret store.
- JetStream on the `rsh-encrypted` storage class.
