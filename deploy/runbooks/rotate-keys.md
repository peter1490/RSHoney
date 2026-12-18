# Rotate keys

| Key | Where | Rotation |
|---|---|---|
| Sensor tunnel key | sensor (T1: delivered by user data; T3: generated on the VM) | Replace the sensor ([add-sensor.md](add-sensor.md)); T1 yearly or on suspicion, T3 on suspicion |
| Farm hub key | secret store `farm/<host>/hub-key` | Publish the new public key to sensors' configuration (control plane, signed) with both keys accepted; update the secret; `site.yml --limit farm` one node at a time; remove the old key after every sensor reports the new one |
| Control signing key (Ed25519, sensor configuration) | secret store, offline copy | Add the new public key to sensors' trusted keys first (new image or signed update), then sign with the new key, then remove the old |
| SSH user CA | secret store | Add the new CA public key to `base_ssh_user_ca_public_key` as a second line, converge all hosts, issue from the new CA, remove the old line, converge |
| TLS (log, intake, bus, API nodes, internal CA leaves) | secret store; cert-manager for in-cluster | Short-lived leaves renew automatically (cert-manager `renewBefore`); for host material update the secret and re-run the role (handlers restart services) |
| Bus credentials (farm, write-only) | secret store `farm/<host>/nats-publish-creds` | Issue new user JWT, update secret, converge farm, revoke old user |
| State passphrase | secret store `tofu/<boundary>/state-passphrase` | OpenTofu `fallback` key provider: configure old as fallback, new as primary, `tofu apply -refresh-only`, then remove the fallback |
| Provider credentials | secret store per boundary | Create new token scoped to the project, update, delete old |

After any rotation: `deploy/validate.sh`, and record the date in the key
register.
