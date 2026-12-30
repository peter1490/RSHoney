# Alerts: what to do for each rule

One section per alert of `deploy/k8s/base/monitoring/rsh-alerts.rules.yaml`,
`rsh-targets.rules.yaml` and `deploy/compose/config/targets.rules.yaml`. Each
rule's `runbook` annotation points at its section. `critical` pages; `warning`
goes to the team's queue.

Looking at a component, as used below:

| Component | Cluster and hosts | Single host (deploy/compose) |
|---|---|---|
| Farm node metrics and readiness | on the host: `curl -s http://127.0.0.1:9101/metrics` and `/readyz` | `docker compose -f deploy/compose/compose.yaml --profile monitoring exec prometheus wget -qO- http://farm:9101/metrics` |
| Farm node log | on the host: `journalctl -u rsh-farm` | `docker compose -f deploy/compose/compose.yaml logs farm` |
| Workers log | `kubectl -n rsh-workers logs deploy/rsh-workers` | `docker compose -f deploy/compose/compose.yaml logs workers` |
| API log | `kubectl -n rsh-control logs deploy/rsh-api` | `docker compose -f deploy/compose/compose.yaml logs api` |
| Kill switches | `rsh kill-switch ls`, `rsh kill-switch get <id>` | the same, through the `cli` service |

Grafana's `RSHoney` dashboards (deploy/k8s/base/monitoring/dashboards) show the
series behind each rule.

## RshTwinGateClosed

`rsh_farm_twin_gate_open` is 0 for a minute: the node hands no session to a twin.
The replica keeps serving.

1. The farm log says why the gate closed: a recorder failure, a containment
   failure or a kill switch on the twin farm.
2. A containment failure is an incident: [containment-breach.md](containment-breach.md).
   A recorder failure: [evidence-export.md](evidence-export.md).
3. A gate closed by a switch opens when the switch is released. A gate that
   tripped on a failure stays closed until rsh-farm restarts: fix the cause first.

## RshNodeKillEngaged

A kill file or the kill list stops everything on this node.

1. Was it you? `rsh kill-switch ls`, and the audit log of the console.
2. If nobody engaged it: `journalctl -u rsh-farm` names the file or signal. An
   unreadable kill file at start engages the node switch too.
3. Release only as described in [kill-switches.md](kill-switches.md), after the
   reason is known.

## RshFarmKillPathDown

The node's pulls of the desired state or of the kill list fail. A switch made in
the console may not reach it within 60 s.

1. Is the control plane up? [control-plane-dr.md](control-plane-dr.md).
2. If it is up, tell an outage from a refusal
   ([kill-switches.md](kill-switches.md), "When the nodes cannot reach the control
   plane"): the `_refused` counters mean something arrived and was rejected.
3. While it lasts, stop what must be stopped with the infrastructure switches.

## RshFarmKillListStale

The applied kill list is older than five minutes. At 24 hours the node stops
everything.

1. Same checks as RshFarmKillPathDown.
2. Also check the node's clock: a clock more than 300 s ahead releases nothing
   and reports the list as stale.

## RshFarmStoppedByKillList

The node serves nothing: no list for a day, a stored list it cannot use (often a
signing key removed too early, see [rotate-keys.md](rotate-keys.md)), or more
switches than it takes.

1. `curl -s http://127.0.0.1:9101/readyz` on the node says which.
2. Restore the pull path or the key; the node applies the next good list by itself.

## RshKillSwitchUnacknowledged

The node holds switches that the control plane has not been told of for two
minutes: the console shows them as not arrived.

1. `rsh kill-switch get <id>` for the switches listed as `pending` or `silent`.
2. The node can stop something without being able to report it: check the pull
   path as for RshFarmKillPathDown.
3. Until the console shows `applied`, treat the switch as not in force and stop
   the target with an infrastructure switch ([kill-switches.md](kill-switches.md)).

## RshKillScanFailing

The node cannot read its kill file or directory. A file dropped there now might
not be seen.

1. `journalctl -u rsh-farm`: permissions, a full or read-only file system, a
   directory replaced by a file.
2. Check `safety.kill_file` and `safety.decoy_kill_dir` of `farm.yaml`.
3. Until fixed, use the console switches or stop the service
   (`systemctl stop rsh-farm`).

## RshKillSwitchUnknownTarget

A sensor or sensor group switch names something this node has never heard of. It
is applied if the target appears later; check it is not a typing error.

1. Compare the targets of `rsh kill-switch ls` with the fleet's sensors and
   sensor groups (`GET /api/v1/sensors`).

## RshFarmNearCapacity

Sessions in use are above 90 % of `limits.max_sessions` for five minutes: new
connections will be refused.

1. Which decoy or source? The farm dashboard's "Sessions per decoy" panel, then
   `rsh sessions search`.
2. A single source flooding is held by the per-source budget
   (`rsh_farm_refused_per_source` grows): nothing to do unless others are
   refused too.
3. Real demand: add a farm node, or raise the limit after checking memory.

## RshFarmReconcileFailures

A new version of a decoy failed to load; the node keeps the old version.

1. `journalctl -u rsh-farm` names the decoy and the error.
2. `rsh-farm --config /etc/rsh/farm/farm.yaml --check` on the node reports every
   profile, persona and file that does not load.
3. Fix and publish again, or roll the decoy back to its previous profile.

## RshEventsWithheld

A persona account's password could not be removed from an event, so the event
was not published: evidence is missing.

1. `journalctl -u rsh-farm` for the anomaly; note the decoy and time.
2. The raw recording of the session still holds it
   ([evidence-export.md](evidence-export.md)).
3. Report it as a defect with the event type.

## RshDesiredStateRefused

A desired-state document was refused (signature, rollback, parse) or a node
token was rejected. The node keeps running what it has.

1. `journalctl -u rsh-farm` says which. After an upgrade, a parse error means the
   control plane sends fields this node does not know: upgrade farm nodes first
   ([farm-upgrade.md](farm-upgrade.md)).
2. A bad signature or an older generation that nothing explains: treat the path
   to the control plane as tampered with
   ([compromised-platform-component.md](compromised-platform-component.md)).

## RshTwinsRefused

Twin hand-overs are refused: the profile is not qualified, the gate is closed, or
the pool is full.

1. The farm dashboard's twin panels and `journalctl -u rsh-farm`.
2. A closed gate: see RshTwinGateClosed.

## RshTwinFailures

A session relayed to a twin failed.

1. On the twin host: the twin agent's log, and the egress self-test status file.
2. Repeated failures of one image: disable the twin pool of that profile.
3. A sign of an escape attempt (a twin behaving unlike its image) is an
   incident: [containment-breach.md](containment-breach.md).

## RshTwinPoolsRefused

The desired state asks for a twin pool this node's drivers cannot run (an unknown
image or template, a driver not configured).

1. `journalctl -u rsh-farm` names the pool and the reason.
2. Fix the pool in the fleet definition or the node's `twin` configuration.

## RshTwinPoolFrozen

`rsh_farm_twin_pool_frozen` is 1 for two minutes: the pool gives no twin. The
replica keeps serving.

1. The farm log says why the pool froze: a containment probe, a twin that could
   not be destroyed, or a kill switch.
2. A kill switch: nothing to do, the pool resumes when it is released. A
   containment failure is an incident: [containment-breach.md](containment-breach.md).
3. A twin that could not be destroyed may still run: on the twin host, the twin
   agent's log and its machines, before anything else.
4. Unless `twins.auto_rearm` is set, the pool stays frozen until rsh-farm
   restarts. Fix the cause first: a restart cuts the node's sessions after the
   drain deadline.

## RshTwinAgentAway

`rsh_farm_twin_agent_answers` is 0 for two minutes: the farm cannot reach
`rsh-twin-agent`. It gets no new twin; the replica keeps serving.

1. `systemctl status rsh-twin-agent` and its log on the node.
2. An agent that runs and still does not answer: its socket's path, group and
   `allow_uids` against the user of rsh-farm.
3. Its machines: a service that stopped or died took them with it, and an agent
   that runs but hears nothing destroys them after its `abandon_after_secs`.

## RshRecorderFailing

The node cannot store sessions. It closes its twin gate; replica sessions that
cannot be recorded are lost as evidence.

1. Disk space and permissions of the recorder's spool on the node.
2. [evidence-export.md](evidence-export.md), "the recorder fails".

## RshEvidenceUploadFailing

Recordings stay in the local spool and do not reach the object store.

1. Is the object store up and are the farm's credentials valid? On a single host:
   `docker compose -f deploy/compose/compose.yaml logs s3 farm`.
2. The spool is bounded: RshEvidenceLost follows when it fills.

## RshEvidenceLost

The object spool is full: recordings are refused or evicted.

1. Restore the object store at once; grow the spool if the outage is planned.
2. Record the window in the case notes: evidence from it is incomplete
   ([evidence-export.md](evidence-export.md)).

## RshEventsLost

Events were refused or dropped because a queue and its spool are full.

1. Which side? `instance` and `job` say farm, workers or API.
2. Is NATS up ([control-plane-dr.md](control-plane-dr.md))? Free space on the
   spool's volume?
3. Note the time window: the data is gone.

## RshSensorDown

A sensor's tunnel went down (no keepalive for `tunnel.dead_after_secs`).

1. The console's Fleet view, or `GET /api/v1/sensors`: its last heartbeat.
2. Cloud provider status. If nothing explains it, treat the sensor as
   compromised: [replace-compromised-sensor.md](replace-compromised-sensor.md).

## RshSensorsSilent

The node authorises sensors and hears no heartbeat from any.

1. The farm's hub port and firewall (`wg` peers are inside rsh-farm; check the
   security group and `rsh_kill` table).
2. A common cause: the farm hub key was changed on one side only
   ([rotate-keys.md](rotate-keys.md)).

## RshSensorKeyRefused

A sensor key the node does not authorise tried to connect.

1. A retired sensor still running: revoke it at the provider.
2. A key nobody knows: treat the sensor as compromised
   ([replace-compromised-sensor.md](replace-compromised-sensor.md)).

## RshFarmEventBufferGrowing

The farm spools events to disk faster than the bus takes them.

1. NATS and the workers' consumers: [control-plane-dr.md](control-plane-dr.md).
2. Check free space on the node's state volume.

## RshBusSpoolGrowing

The same for the workers or the API.

1. [control-plane-dr.md](control-plane-dr.md).

## RshFarmBusDisconnected

The farm node has no connection to NATS. Decoys keep serving; events spool.

1. NATS up? Its account for this node, and the firewall between them.
2. `journalctl -u rsh-farm` for authentication errors (rotated credentials).

## RshBusDisconnected

The workers or the API lost the bus.

1. [control-plane-dr.md](control-plane-dr.md).

## RshPipelineLag

Events are processed more than five minutes after they happened.

1. The pipeline dashboard: queue depth, stage latency, sink failures.
2. A slow or failing store: RshSinkFailing. More load: add workers.

## RshDeadLetters

Events were moved to the dead-letter subject after `max_deliveries` attempts.

1. The workers' log names the reason; `rsh admin quarantines` lists events set
   aside as invalid.
2. They are kept on the dead-letter subjects (`rsh.dlq.…`). Once the cause is
   fixed, re-run the time range with
   `rsh-workers replay --stream <stream> --from <time> --to <time>`.

## RshQuarantinedEvents

Events failed validation and were set aside; they are not in the events store.

1. `rsh admin quarantines --code <code>` for the newest ones.
2. One producer after an upgrade: a schema mismatch
   ([farm-upgrade.md](farm-upgrade.md), order of a release).

## RshSinkFailing

A sink (events store, state store, publication) has failed for five minutes.

1. The workers' log, then the store's health:
   `docker compose -f deploy/compose/compose.yaml logs clickhouse postgres` on a
   single host.
2. Events are not acknowledged while it fails; nothing is lost while NATS holds
   them.

## RshCheckpointFailing

The pipeline cannot save its checkpoints: after a restart it would redo or lose
work.

1. The state store: connections, disk space, permissions.

## RshEnrichProviderDown

An enrichment provider of the workers has been down for ten minutes: events
lack its fields.

1. The workers' log names the provider; check its file or URL.

## RshProducerSilent

No event from a farm node for six hours: the node is gone, or nobody touched its
decoys.

1. [missing-signal.md](missing-signal.md).

## RshTargetDown

Prometheus cannot scrape a target.

1. [missing-signal.md](missing-signal.md).

## RshTargetMissing

The job has no target at all.

1. [missing-signal.md](missing-signal.md).

## RshWorkersNotReady

rsh-workers reports not ready for five minutes.

1. The status page says which check fails. The workers' image has no shell and
   no HTTP client, so ask from outside it. Cluster:
   `kubectl -n rsh-workers port-forward deploy/rsh-workers 9102:9102`, then
   `curl -s http://127.0.0.1:9102/status`. Single host:
   `docker compose -f deploy/compose/compose.yaml --profile monitoring exec prometheus wget -qO- http://workers:9102/status`.
2. The bus and the store (see the other pipeline alerts).

## RshWorkerPanics

A stage or a farm session panicked. Hostile input may have found a defect.

1. Keep the logs and the session's recording.
2. [compromised-platform-component.md](compromised-platform-component.md) if the
   process behaves unlike before; otherwise report the defect with the input.

## RshApiErrors

The API answers with server errors.

1. The API log; the stores' health ([control-plane-dr.md](control-plane-dr.md)).

## RshDiskAlmostFull

Under 10 % free on a host file system.

1. What grows? Spools (farm), stores (ClickHouse, NATS, object store), logs.
2. Retention: `rsh admin retention` shows the periods and what a change deletes.

## RshVolumeAlmostFull

The same for a cluster volume.

1. `kubectl -n rsh-data get pvc`; grow the claim, or lower retention
   (`rsh admin retention`).

## RshCertificateExpiring

A probed certificate expires within 14 days.

1. [rotate-keys.md](rotate-keys.md), TLS.
