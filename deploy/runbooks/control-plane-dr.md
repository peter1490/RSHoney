# Disaster recovery of the control plane (Z3) without touching the decoys

The data plane does not depend on Z3 being up: sensors keep their tunnels to
the farm; the farm spools events (`/var/spool/rsh-farm`, quota 20 GB) while the
bus is unreachable; Z3 never initiates towards Z0–Z2, so rebuilding it needs no
change on sensors, farm or twins.

1. Freeze changes: no exposure or egress changes until Z3 is back.
2. `tofu/roots/control-plane`: plan; if the cluster is lost, apply recreates it
   (same VPC connector, same internal load-balancer addresses 10.66.3.10–13 —
   the farm's rulesets and configuration stay valid).
3. Reinstall add-ons (pinned), then `kustomize build overlays/prod | kubectl apply -f -`.
4. Restore PostgreSQL from the object store ([backup-restore.md](backup-restore.md));
   ClickHouse from its backups; NATS JetStream streams are rebuilt empty.
5. Check: the farm reconnects to NATS and drains its spool; host telemetry
   flows again (6514/4317); `zonectl.py check-rendered` on the live manifests.
6. Do not run `site.yml` against the farm, twins or sensors as part of this
   procedure.
