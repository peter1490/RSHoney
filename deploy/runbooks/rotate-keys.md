# Rotate keys

| Key | Where | Rotation |
|---|---|---|
| Sensor tunnel key | sensor (T1: delivered by user data; T3: generated on the VM) | [Tunnel keys](#tunnel-keys); T1 yearly or on suspicion, T3 on suspicion |
| Farm hub key | secret store `farm/<host>/hub-key` | [Tunnel keys](#tunnel-keys) |
| Profile bundle signing key | the signer's offline key; public half in `farm_bundle_keys` | [Profile signing key](#profile-signing-key) |
| Credential peppers | the credentials key file of rsh-workers and rsh-api | [Peppers](#peppers) |
| Fleet signing key (Ed25519, desired state and kill lists) | API `[signing] key_file` (Secret `rsh-api-keys`, compose volume) | Below |
| Sealing key (stored secrets) | API `[sealing] key_file` | Below |
| Credential field keys (encryption) | `credentials.keys_file` of rsh-api and rsh-workers | Add a new key as the current one in both, restart workers then the API; keep the old ones: stored passwords need them until they expire |
| Recorder signing key (farm) | secret store `farm/<host>/recorder-key`; public half in the API's `recorder-keys.yaml` | Below |
| Node tokens | secret store `farm/<host>/node-token`, sensor token | [Node tokens](#node-tokens) |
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

1. Add a new first line, keep the old ones: a new key id (`k2`), a space, the
   output of `openssl rand -hex 32`.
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

## Tunnel keys

Every tunnel key is pinned by the other end, in that end's own configuration; the
desired state does not carry hub keys to sensors.

- **Sensor key**: replace the sensor. The new one gets a new key
  (`rsh-edge genkey <file>`), the fleet names its public half, and the old
  sensor is retired ([replace-compromised-sensor.md](replace-compromised-sensor.md)).
  With a suspected compromise, engage the sensor switch first
  ([kill-switches.md](kill-switches.md)).
- **Farm hub key**, one node at a time (a hub has one key, a sensor entry one
  public key per node):
  1. New key: `rsh-edge genkey hub.new` prints the public half.
  2. Replace the sensors with a configuration that names the new public key for
     this node. Until step 3 they count this node down and use the others: with a
     single farm node, the decoys behind sensors do not answer in between.
  3. Put the key in the secret store, converge the node
     (`ansible-playbook playbooks/site.yml --limit farm`).
  4. `rsh_farm_tunnel_heartbeats` grows again on the node; then the next node.

## Node tokens

One per farm node and sensor. `POST /api/v1/node-credentials/{id}/rotate`
returns the new token once; the old one keeps working for the overlap. Store it
(`farm/<host>/node-token`, or the sensor's configuration), converge the node,
check that `rsh_farm_desired_state_refused` stays flat, then check the old
credential's last use in `GET /api/v1/node-credentials`. A leaked token:
`DELETE /api/v1/node-credentials/{id}` at once (the node goes dark until it has a
new one).

## Profile signing key

Farm nodes load only profile bundles signed by a key of `catalog.bundle_keys`
(`farm_bundle_keys` of the farm role) while `require_bundle_signature` is true.
The private key stays with whoever signs releases: never on a farm node or in the
control plane.

1. New key: `install -m 0600 /dev/null bundle-signing.new` then
   `openssl genpkey -algorithm ed25519 -out bundle-signing.new`.
2. Its public half, 64 hex digits:
   `openssl pkey -in bundle-signing.new -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n'`.
3. Add it under a new key id **beside** the old one in `farm_bundle_keys`,
   converge the farm nodes, check one:
   `rsh-farm --config /etc/rsh/farm/farm.yaml --check`.
4. Sign every release in use again, after reading it:
   `sh deploy/compose/bootstrap/sign-bundle.sh bundle-signing.new <key id> bundle/manifest.yaml > bundle/signature.yaml`.
   Upload and publish.
5. When every node runs the new releases, remove the old key id and converge.

### Single host (deploy/compose)

The private key lives in the `bundle-key` volume, `init` writes its public half
into the farm's configuration, and there is one trusted key. The farm reads its
configuration only at start, and `up` alone does not restart it: **until the
restart below the running farm keeps trusting the old key** and does not know
the new one.

```sh
# The key the farm trusts now: note it.
docker compose -f deploy/compose/compose.yaml exec -T farm-guard grep -A1 'bundle_keys:' /run/rsh/guard/farm.yaml
# Remove the private key: `init` makes a new one at the next `up`.
docker compose -f deploy/compose/compose.yaml run --rm --no-deps -T --entrypoint rm init /run/rsh/signing/bundle-signing.pem
# A new key, the shipped bundles signed again, the farm's configuration rendered.
docker compose -f deploy/compose/compose.yaml up -d --wait
# Exit 0 once that configuration is handed to the farm (seconds); repeat until then.
docker compose -f deploy/compose/compose.yaml exec -T farm-guard /bin/sh /opt/rsh/bootstrap/guard.sh check
docker compose -f deploy/compose/compose.yaml restart farm
# Another key than the one noted, and the farm can load what it is to serve.
docker compose -f deploy/compose/compose.yaml exec -T farm-guard grep -A1 'bundle_keys:' /run/rsh/guard/farm.yaml
docker compose -f deploy/compose/compose.yaml run --rm --no-deps -T farm --config /run/rsh/guard/farm.yaml --check
```

Releases uploaded by hand are signed by the old key and are now refused: sign
each again with the `sign` service and upload it again. A backup taken before
the rotation holds the old key: after restoring one, rotate again.

### A compromised key

On the cluster, remove it from `farm_bundle_keys` first (nodes then refuse
everything it signed, including releases in use), then sign again. On a single
host, stop the farm with its kill file before the steps above. Not with the
global kill switch: it pauses the decoys, and the last check would then skip
every one of them (`skipped`) and prove nothing.

```sh
docker compose -f deploy/compose/compose.yaml run --rm --no-deps -T --entrypoint touch init /var/lib/rsh-farm/KILL
```

Run the steps above. In the output of their last check every decoy must show
`ok`, not `skipped` (a decoy that a kill switch holds is skipped: release the
switch and check again). Only then, two people:

```sh
docker compose -f deploy/compose/compose.yaml run --rm --no-deps -T --entrypoint rm init /var/lib/rsh-farm/KILL
```

## Peppers

Peppers key the hashes that group attempted passwords and match honey
credentials. A plain swap would split every grouping, so the rotation has two
phases (rsh-credintel, `PepperRotation`):

1. Add the new pepper to the key file of rsh-workers and rsh-api, without
   `current`; restart workers, then the API.
2. Set `stages.credentials.rotation: { next: <new id> }` in the workers'
   configuration and restart them. Wait at least the longest detector window.
3. Switch: move `current: true` to the new pepper, and set
   `rotation: { previous: <old id>, previous_until: <timestamp> }`. Restart
   workers, then the API.
4. After `previous_until`, remove `rotation`. Keep the old pepper in the file
   while stored hashes must still be read. Honey credentials registered by hash
   before the switch match only under `previous`: register them again.

After any rotation: `deploy/validate.sh`, and record the date in the key
register.
