# Add a sensor

## T1 (cloud, unattributed)

1. Choose provider, location, a **neutral** host name (`vm-…`; names with
   rsh/honey/decoy/sensor are refused) and, if the persona needs it, a PTR.
2. Generate the tunnel key pair offline (`rsh-edge genkey key`) and store the
   private key at `sensors/<id>/tunnel-key` in the secret store; register the
   public key with the farm hub configuration.
3. Add the sensor to `var.sensors` of `tofu/roots/t1-sensors` (in the
   operator's untracked tfvars) with its `sensor_config` (decoys, farm nodes).
4. `tofu plan -out plan.bin` (wrapper exports `TF_VAR_tunnel_keys`,
   `TF_VAR_log_tls` and the state passphrase from the secret store); review;
   apply.
5. Copy `sensor_addresses` into `z0_sensor` of `zones/environments/<env>.yaml`;
   `zonectl.py generate && zonectl.py check`; commit; converge the farm
   (`site.yml --limit farm`) and re-plan `core` so the hub and the farm's
   provider firewall admit the new tunnel.
6. Check: the farm sees the tunnel up; decoys stay dark until the pre-exposure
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
