# Add a sensor

## T1 (cloud, unattributed)

1. Choose provider, location, a **neutral** host name (`vm-…`; names with
   rsh/honey/decoy/sensor are refused) and, if the persona needs it, a PTR.
2. Generate the tunnel key pair offline (`rsh-edge genkey key`) and store the
   private key at `sensors/<id>/tunnel-key` in the secret store; register the
   public key with the farm hub configuration.
3. Add the sensor to `var.sensors` of `tofu/roots/t1-sensors` (in the
   operator's untracked tfvars) with its `sensor_config` (decoys, farm nodes).
4. For a sensor that pulls signed state and kill switches (every
   internet-facing one): issue its token (`POST /api/v1/sensors/{id}/credentials`,
   shown once), store it at `sensors/<id>/node-token`, and give it to the plan as
   `TF_VAR_node_credentials` with the node gateway's CA. Its `sensor_config`
   carries `control.url` and `control.trusted_keys` (see "Signed state and kill
   switches" below).
5. `tofu plan -out plan.bin` (wrapper exports `TF_VAR_tunnel_keys`,
   `TF_VAR_log_tls` and the state passphrase from the secret store); review;
   apply.
6. Copy `sensor_addresses` into `z0_sensor` of `zones/environments/<env>.yaml`;
   `zonectl.py generate && zonectl.py check`; commit; converge the farm
   (`site.yml --limit farm`) and re-plan `core` so the hub and the farm's
   provider firewall admit the new tunnel.
7. Check: the farm sees the tunnel up; decoys stay dark until the pre-exposure
   checklist for them is signed.

## T3 (internal)

1. `tofu -chdir=tofu/roots/t3-internal-sensor plan` with the address, gateway
   and decoys from the network team; hand them `user_data` (NoCloud seed) and
   `corp_firewall_request` — the request lists the tunnel and nothing else.
2. The hypervisor team boots the sensor image with the seed. At first boot it
   generates its key and prints the **public** key on the console.
3. Read it over the console with the network team; register it with the hub
   (two people). The private key never leaves the VM.
4. Add the sensor's address to `z0_sensor_internal`, regenerate, converge the
   farm. Declare the decoy names and addresses to the network, directory and
   endpoint teams (docs/07 §3).

## Signed state and kill switches

Before the first sensor with a control flow: the control plane must be a release
that signs the kill list again periodically, and sensors and farm nodes (the
tunnel hub) must be of the same release ([farm-upgrade.md](farm-upgrade.md),
"Order of a release").

A sensor with `control` in `sensor.yaml` pulls two signed documents:
`GET /api/v1/nodes/desired-state` and `GET /api/v1/nodes/kill-switches`. It has
one way there: a TCP relay on the farm nodes (port 8443, flow
`sensor-config-pull`; role `farm`, `farm_sensor_relay_*`), which carries the
TLS session through to the control plane's node gateway. So:

- `control.url` uses a name or address that reaches the farm from the sensor
  and is in the node gateway's certificate. For an unattributed sensor it must
  not name the organisation (docs/07 §5.1).
- The sensor's clock must be right (chrony, from the ops mirror): signed lists
  are checked for age.
- It warns after 5 minutes without a fresh kill list and goes dark after
  `control.kill_max_age_secs`. This repository leaves the default (one day):
  long enough that a control-plane outage does not take decoys down (docs/01),
  short enough that a cut-off sensor stops the same day. Lower it only with
  that trade-off in mind; the console kill switch does not depend on it while
  the path works.

**Internal (T3) sensors have only their tunnel.** No `control`, so they get no
signed kill switches and no signed state: a console switch ends their sessions
at the farm (and takes their tunnel key away), and the infrastructure switch is
`ansible-playbook playbooks/kill-switch.yml -e '{"kill_scope":"sensor","kill_addresses":["<public address they come from>"]}'`
on the farm side. The sensor itself keeps capturing until its hypervisor team
powers it off.
