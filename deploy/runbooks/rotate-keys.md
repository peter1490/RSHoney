# Rotate keys

| Key | Where | Rotation |
|---|---|---|
| Sensor tunnel key | sensor (T1: delivered by user data; T3: generated on the VM) | Replace the sensor ([add-sensor.md](add-sensor.md)); T1 yearly or on suspicion, T3 on suspicion |
| Farm hub key | secret store `farm/<host>/hub-key` | Publish the new public key to sensors' configuration (control plane, signed) with both keys accepted; update the secret; `site.yml --limit farm` one node at a time; remove the old key after every sensor reports the new one |
| Fleet signing key (Ed25519, desired state and kill lists) | API `[signing] key_file` (Secret `rsh-api-keys`, compose volume) | Below |
| Sealing key (stored secrets) | API `[sealing] key_file` | Below |
| Credential field keys | `credentials.keys_file` of rsh-api and rsh-workers | Add a new key as the current one in both, restart workers then the API; keep the old ones: stored passwords need them until they expire |
| Recorder signing key (farm) | secret store `farm/<host>/recorder-key`; public half in the API's `recorder-keys.yaml` | Below |
| Node tokens | secret store `farm/<host>/node-token`, sensor token | `POST /api/v1/node-credentials/{id}/rotate` (shown once; the old token keeps working for its overlap), update the secret, converge the node |
| SSH user CA | secret store | Add the new CA public key to `base_ssh_user_ca_public_key` as a second line, converge all hosts, issue from the new CA, remove the old line, converge |
| TLS (log, intake, bus, API nodes, internal CA leaves) | secret store; cert-manager for in-cluster | Short-lived leaves renew automatically (cert-manager `renewBefore`); for host material update the secret and re-run the role (handlers restart services) |
| Bus credentials (farm, write-only) | secret store `farm/<host>/nats-publish-creds` | Issue new user JWT, update secret, converge farm, revoke old user |
| State passphrase | secret store `tofu/<boundary>/state-passphrase` | OpenTofu `fallback` key provider: configure old as fallback, new as primary, `tofu apply -refresh-only`, then remove the fallback |
| Provider credentials | secret store per boundary | Create new token scoped to the project, update, delete old |

## Fleet signing key

Nodes accept only keys they pin, so the new public key goes out first.

1. Make the new seed (64 hex digits) in a file only you can read:
   `install -m 0600 /dev/null fleet-signing.new && openssl rand -hex 32 > fleet-signing.new`.
2. Its public half: `RSH_API_SIGNING_KEY_FILE=fleet-signing.new rsh-api --print-signing-key`.
3. Add it **beside** the old one to `farm_trusted_keys` and
   `sensor_trusted_keys`, converge every farm node, check
   `rsh-farm --config /etc/rsh/farm/farm.yaml --check` on one.
   Sensors from images have no SSH, so no playbook reaches them: put both keys in
   `control.trusted_keys` of their `sensor_config` and replace each one
   ([replace-compromised-sensor.md](replace-compromised-sensor.md) has the
   commands). Do not go on while a sensor trusts the old key only: it would refuse
   everything signed from step 4 on, kill switches included, and go dark after
   `control.kill_max_age_secs`.
4. Replace the API's key file with the new seed and restart rsh-api.
5. Sign again: published documents are stored with their signature, so the
   desired state stays signed by the old key until somebody publishes.
   `POST /api/v1/desired-state/publish`, then check that `key_id` of
   `GET /api/v1/desired-state` is the new key's. The kill list is a second document:
   it is signed again when a switch changes, or by itself in a release that signs it
   periodically. Wait for that too.
6. When every node applied that generation (`GET /api/v1/farm-nodes`,
   `GET /api/v1/sensors`), look at what each node has on disk. A node applies it
   at start, and a stored document signed by a key it no longer trusts cannot be
   used: a farm node then **stops everything** until it gets a current kill list,
   and serves nothing until it gets a desired state.
   - Farm nodes, each one:
     `grep -o 'key_id[^,]*' /var/lib/rsh-farm/state/kill-switches.last.json`.
     No such file: that release keeps no kill list on disk.
   - Sensors with a shell (host mode):
     `grep -o 'key_id[^,]*' /var/lib/rsh-edge/desired-state.json.kill-switches`.
   Every line must name the new key. Only then remove the old key from the farm
   nodes, and from the sensors when they are next replaced.

A compromised key: skip the overlap, stop the plane with the infrastructure
switches first ([compromised-platform-component.md](compromised-platform-component.md)).

## Sealing key

The file holds `<key id> <64 hex digits>` per line; the first line seals, every
line opens.

1. Add a new first line (`k2 $(openssl rand -hex 32)`), keep the old ones.
2. Restart rsh-api.
3. `POST /api/v1/admin/secrets/reseal` until it reports no conflicts and nothing
   unreadable.
4. Remove the old line and restart. Losing the file loses every stored secret:
   it belongs in the secret store's backup.

## Recorder signing key

1. New seed for the node; public half as for the fleet key
   (`RSH_API_SIGNING_KEY_FILE=<seed> rsh-api --print-signing-key`).
2. **Add** the public key, under a new key id, to the API's `recorder-keys.yaml`;
   never remove an old one while recordings sealed with it are kept.
3. Set the node's `farm_recorder_key_id` to the new id, update the secret,
   converge the node.

After any rotation: `deploy/validate.sh`, and record the date in the key
register.
