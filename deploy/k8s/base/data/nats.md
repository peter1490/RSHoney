# NATS (zone z3_nats) — connection point

NATS is installed from the official Helm chart (pinned chart version and image
digest in the release values, not rendered by Kustomize). The zone model and
the generated NetworkPolicy select its pods by `app.kubernetes.io/name: nats`
in `rsh-data`. Requirements on that installation:

- TLS on 4222 for clients and 6222 for routes (flows `farm-events`,
  `api-nats`, `nats-cluster`); the prod overlay's internal load balancer
  10.66.3.10 fronts 4222 for the farm with `externalTrafficPolicy: Local`.
- One account for the platform (`RSH`: `rsh-api`, `rsh-workers`, `rsh-intake`,
  each with its own user; JetStream and every stream) and **one account per farm
  node**. `python3 deploy/tools/nats-accounts.py <node>...` writes them as a
  server configuration block; with operator/account JWTs (credentials files,
  `farm_bus_creds_ref`) the same exports and imports are claims of the account
  JWTs, which this repository does not generate and has not verified.
  - The `RSH` account exports, to that node's account only, as services:
    `rsh.farm.<id>.>`, `$KV.rsh-farm-state-<id>.>`,
    `$JS.API.STREAM.INFO.KV_rsh-farm-state-<id>`,
    `$JS.API.DIRECT.GET.KV_rsh-farm-state-<id>.>` and
    `$JS.API.STREAM.MSG.GET.KV_rsh-farm-state-<id>`.
  - The node's account imports them, the JetStream ones under the prefix
    `RSHJS.API` (imported under `$JS.API`, the server's own "JetStream not
    enabled" answer races the real one). Its user publishes only those subjects
    and subscribes only to `_INBOX_farm.<id>.>`.
  - `<id>` is the farm role's `farm_bus_id`. Adding a node means an account
    here, its bucket in `rsh-workers-config.yaml`, then the node.
- Why accounts and not narrow users: nats-server does not check the reply subject
  a client names. Inside the platform's account, a farm credential could have a
  stored value "answered" to `rsh.dlq.>` or to a worker's inbox. A reply cannot
  leave its account.
- What a taken node can still do: publish any event under its own id (including
  a `Rsh-Producer-Id` of another node in the header: the workers do not check it
  against the subject), and empty its own state bucket with one roll-up message
  (the server can forbid that per stream, but rsh-bus allows it again at every
  workers start).
- JetStream on the `rsh-encrypted` storage class.
