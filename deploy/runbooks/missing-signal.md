# A target is missing or down, or a node is silent

Alerts: `RshTargetMissing`, `RshTargetDown`, `RshProducerSilent`.

A signal that stops is not proof that all is well. Treat it as unknown until the
thing itself has been looked at.

## A target of the control plane

`RshTargetMissing`: Prometheus finds no target of the job at all (no pod, or the
scrape configuration or its access to the API server is broken).
`RshTargetDown`: it finds one and cannot read it.

1. `kubectl -n rsh-control get pods`, `kubectl -n rsh-workers get pods`,
   `kubectl -n rsh-data get pods`.
2. rsh-api only: its metrics port answers 401 until the Secret
   `rsh-api-metrics-key` holds a valid API key with `admin.manage`, and again
   when that key expires or is revoked.
3. A platform part that restarted on its own or that nobody can explain:
   [compromised-platform-component.md](compromised-platform-component.md).

## A farm node that is silent

Farm nodes are not scraped in production: `RshProducerSilent` is what the
control plane sees. It cannot tell a node that is gone from decoys nobody
touched.

1. On the node: `systemctl status rsh-farm`, `journalctl -u rsh-farm`.
2. A node that cannot be reached: treat it as compromised until it is accounted
   for ([compromised-platform-component.md](compromised-platform-component.md)).
3. A node that is fine and quiet: nothing to do.
