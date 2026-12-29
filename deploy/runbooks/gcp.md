# A farm with Firecracker twins on Google Cloud

One Compute Engine VM is the farm node and runs its own twins. A second small VM is the
bastion. The control plane stays on your Kubernetes machine. Sensors go in a second
project.

```text
internet ──> sensors (their own project)
                │ tunnel udp 51820
admin ──ssh──> bastion ──ssh──> farm VM: rsh-farm ── rsh-twin-agent ── 4 slots, one twin each
                                  │ tcp 4222, 8443, 6514, 4317
                                  ▼
                       control plane (Kubernetes machine)
```

**Nothing here has run on Google Cloud.** No account was used. Each step says what did run.
"Not run: needs an account" means the command was written from Google's documentation or
from this repository and was never executed.

## How this form departs from the plan

[docs/07](../../docs/07-security-safety-legal.md) §2.3 wants twins on hosts that run nothing
else. Here the twins share the VM of the farm. The reason: the Firecracker driver starts
local processes, and the farm reaches its agent through a local socket. A second host needs
a remote driver, which does not exist yet.

What still separates an intruder from the farm:

1. **The microVM.** The intruder is root in a Linux guest with its own kernel. The devices
   are virtio ones, behind KVM.
2. **The jailer.** Each slot's Firecracker runs in a chroot with its own uid (65010 and up),
   in its own cgroup, with Firecracker's seccomp filters.
3. **The network.** Each slot is a namespace with its own nftables rules. The guest reaches
   the farm's fake internet and nothing else; the host forwards nothing for it.
4. **The agent.** `rsh-farm`, which reads attacker bytes, has no privilege. Only
   `rsh-twin-agent` runs as root, and it starts only the machines its own configuration
   describes.
5. **The cloud.** The VM has no service account, and its firewall denies all but the listed
   flows.

What does not: an intruder who breaks out of the microVM and the jailer, or through KVM,
is on the machine that holds the farm's keys (tunnel hub, bus, node token, recording
signature, object-store write key) and its recordings. Treat that as
[compromised-platform-component.md](compromised-platform-component.md), and revoke all of
them.

## Before you start

### Accounts and billing

The plan (D5 in [docs/README.md](../../docs/README.md)) wants provider accounts and address
space with no technical or billing link to the company, and the farm in one EU region. The
simple way: a project of its own, in no company organisation, billed to a billing account
used for nothing else; and a second one for the sensors (docs/07 §5.1).

When that is not possible (the company insists on its billing or organisation):

- Put the project in a folder of its own, outside the landing zone: no shared VPC, no
  peering, no interconnect, no VPN to corporate networks, no inherited IAM bindings beyond
  the few people who run it.
- Use a billing sub-account or at least a separate project and neutral names. Project ids
  are readable from inside a sensor.
- Write the departure down and have the security owner accept it: abuse reports and
  suspensions then land on the company's account, and one suspended project can affect
  others under the same billing account.

### Google's acceptable use policy

The [Acceptable Use Policy](https://cloud.google.com/terms/aup) (read on 29 December 2026)
does not name honeypots. It says you must not use the services, or let third parties use
them, among other things:

- "to violate, or encourage the violation of, the legal rights of others;"
- "to distribute viruses, worms, Trojan horses, corrupted files, hoaxes or other items of a
  destructive or deceptive nature;"
- "to gain unauthorized access to, disrupt, or impair the use of the Services, or the
  equipment used to provide the Services, by customers, authorized resellers, or other
  authorized users;"

A decoy is deceptive by design, holds attackers' files, and lets strangers log in to a VM.
What keeps that within the policy is containment: no connection leaves a twin, and what a
decoy fetches goes through a policy or not at all. Whether that is enough is a legal
reading, not an engineering one: it belongs to the hosting review of phase 0 (D8). Keep
[abuse-complaint.md](abuse-complaint.md) at hand.

### Nested virtualisation

Twins need `/dev/kvm` inside the VM. Google's restrictions
([overview](https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/overview)):
not on E2, not on memory-optimised types other than M4 and M4N, not on Arm, not on AMD other
than N4D; the first-level hypervisor must be Linux KVM. The OpenTofu module `google/host`
refuses a type that cannot.

An organisation can forbid it
([managing the constraint](https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/managing-constraint)).
Step 2 checks. A project with no organisation has no such policy.

An organisation may also forbid external addresses (`compute.vmExternalIpAccess`): the farm
and the bastion each need one.

### Machines

| VM | Type | Boot disk | Data disk |
|---|---|---|---|
| `farm-1` | `n2-standard-8` (8 vCPU, 32 GB) | 80 GB | 100 GB |
| `bastion-1` | `e2-small` | 20 GB | none |

Where the figures come from:

- A twin has 2 vCPUs and 1 GiB of memory, plus 64 MiB for its Firecracker process.
- Each twin has a private disk of up to 8 GiB virtual (about 650 MB real when it starts),
  on the boot disk. The driver keeps 2 GiB free and refuses a twin that would not fit.
- The image's kind asks for one warm twin and allows two of them at once. A third intruder
  gets the emulated shell until one ends. A session lasts 30 minutes at most, 10 idle.
- 4 slots; `rsh-farm` may use up to 8 GiB (`farm_memory_max`).
- A twin answers 8 to 9 s after its start on an idle host. Up to 67 s was seen on a host
  short of free memory: leave memory for the page cache.

These figures come from arm64 KVM on a Mac and from the limits in the configuration. Nothing
was measured on x86_64 or on Google Cloud, and no smaller type was tried. For prices use
Google's [calculator](https://cloud.google.com/products/calculator); none are quoted here.

### What you need

- On your machine: `gcloud`, OpenTofu 1.13, `ssh`, and Ansible at the versions of
  `deploy/tools/requirements.lock`.
- A build machine: Debian 13, **x86_64**, root, internet access. A throwaway VM will do.
- The control plane running on the Kubernetes machine ([bootstrap.md](bootstrap.md), steps
  2, 5 and 9), with a secret store (Vault or OpenBao).
- An apt mirror or caching proxy of your own at a fixed address: the hosts have no other way
  to Debian.
- Two DNS names the farm can resolve with public DNS (or addresses), present in the
  certificates: the node gateway of the control plane and the log intake. Choose names that
  do not name the company.

## Steps

Placeholders: `PROJECT`, `BILLING`, `BUCKET`. Region `europe-west1`, zone `europe-west1-b`.

### 1. The project

Not run: needs an account.

```sh
gcloud auth login                        # for the gcloud commands of this guide
gcloud projects create PROJECT
gcloud billing projects link PROJECT --billing-account=BILLING
gcloud services enable compute.googleapis.com orgpolicy.googleapis.com --project=PROJECT
gcloud auth application-default login    # for OpenTofu: a separate login
```

Check: `gcloud services list --enabled --project=PROJECT` shows both.

### 2. Nested virtualisation is allowed

Not run: needs an account.

```sh
gcloud org-policies describe compute.managed.disableNestedVirtualization --project=PROJECT --effective
gcloud org-policies describe compute.disableNestedVirtualization --project=PROJECT --effective
```

Check: neither answers `enforce: true`. If one does, ask for an exception on this project,
or stop here.

### 3. The state bucket

Not run: needs an account.

```sh
gcloud storage buckets create gs://BUCKET --project=PROJECT --location=europe-west1 \
  --uniform-bucket-level-access --public-access-prevention
gcloud storage buckets update gs://BUCKET --versioning
```

Do not set a retention policy on this bucket: OpenTofu replaces the state object. The state
is encrypted on your machine before it is written
([tofu/README.md](../tofu/README.md)).

Check: `gcloud storage buckets describe gs://BUCKET` shows versioning on and public access
prevention enforced.

### 4. The SSH certificate authority

Run on a Mac.

```sh
ssh-keygen -t ed25519 -f ssh-user-ca -C rsh-ssh-user-ca      # keep this one off line
ssh-keygen -s ssh-user-ca -I you -n rsh-admin -V +12h ~/.ssh/id_ed25519.pub
```

The second command writes `id_ed25519-cert.pub` next to your key, where `ssh` finds it.

Check: `ssh-keygen -L -f ~/.ssh/id_ed25519-cert.pub` shows the principal `rsh-admin`.

The certificate lasts 12 hours; `ssh` and Ansible are then refused. To renew it, run the second
command again wherever the CA key is kept, and copy the new `id_ed25519-cert.pub` back if that
is another machine. Nothing renews it by itself.

### 5. The environment file

In `deploy/zones/environments/gcp.yaml` replace the placeholders you know now:

- `admin_clients`: the public address you connect from, as a `/32`. A wrong value here locks
  you out;
- every `203.0.113.100`: the Kubernetes machine;
- `ops_mirror`, `secret_store`, `objstore`: yours;
- `z1_decoys`: the addresses your decoys will have.

Then generate the rules. Run.

```sh
python3 deploy/zones/zonectl.py generate --env gcp
python3 deploy/zones/zonectl.py check --env gcp
```

Check: `check` passes. Commit the file and what was generated.

### 6. The two VMs

The plan of this root is covered by `tofu test` with a mocked provider. `apply` was not run:
needs an account.

In `deploy/tofu/roots/core-gcp`, copy `backend.hcl.example` to `backend.hcl` and set the
bucket. Write `terraform.tfvars` (both files are ignored by git):

```hcl
project_id  = "PROJECT"
ssh_user_ca = "ssh-ed25519 AAAA... rsh-ssh-user-ca"   # the content of ssh-user-ca.pub
hosts = {
  farm-1    = { zone_id = "z1_farm", server_type = "n2-standard-8", private_ip = "10.66.1.10", nested_virtualization = true, boot_volume_gb = 80, data_volume_gb = 100 }
  bastion-1 = { zone_id = "z5_bastion", server_type = "e2-small", private_ip = "10.66.1.5" }
}
```

The state passphrase (32 characters or more) comes from your secret store, never from a
file:

```sh
cd deploy/tofu/roots/core-gcp
export TF_VAR_state_passphrase=...   # from the store
tofu init -backend-config=backend.hcl
tofu plan -out plan.bin
tofu apply plan.bin
tofu output hosts
```

Check: the output lists both VMs with a public and a private address.

### 7. The real addresses

Put the two public addresses in `z1_farm` and `z5_bastion` of the environment file, run step
5's two commands again, then `tofu plan -out plan.bin` and `tofu apply plan.bin`.

Check: the second plan changes firewall rules only.

Put the same addresses in `deploy/ansible/inventories/gcp`: `ansible_host` of `bastion-1`
in `hosts.yml`, the `ProxyJump` address in `group_vars/all.yml`.

### 8. First logins

At first boot each VM makes the account `rsh-admin`, which accepts certificates of your CA
and nothing else. That script was run on a Debian 13 tree: the certificate logs in and has
`sudo`; no certificate, another CA, another principal and `root` are refused. It has not run
on Compute Engine.

```sh
ssh rsh-admin@BASTION_ADDRESS true
ssh -J rsh-admin@BASTION_ADDRESS -o UserKnownHostsFile=~/.ssh/known_hosts.rsh rsh-admin@10.66.1.10 true
```

The first connection records each host key on trust. Only your address can reach the
bastion at that moment.

Check, on the farm VM:

```sh
grep -cwE 'vmx|svm' /proc/cpuinfo    # more than 0
ls -l /dev/kvm
python3 --version                    # Ansible needs it
```

### 9. The binaries, Firecracker and the image

On the build machine, from a checkout. Not run on x86_64 (`twins/debian`'s own build and
check were run on arm64).

```sh
cargo build --release -p rsh-farm --bin rsh-farm --features rsh-farm/all-services
cargo build --release -p rsh-twin --bin rsh-twin-agent
sudo apt-get install mmdebstrap fdisk e2fsprogs python3-yaml debian-archive-keyring
sudo twins/debian/build.sh twins/debian/personas/illustrative-jump-01.yaml /var/lib/rsh-twin/debian
sha256sum target/release/rsh-farm target/release/rsh-twin-agent /var/lib/rsh-twin/debian/manifest.json
```

The shipped persona is illustrative: write your own
([twins/debian/README.md](../../twins/debian/README.md)). Its accounts and passwords must be
those of the decoy's persona on the farm.

Copy the two binaries to `deploy/ansible/artifacts/` on your machine as
`rsh-farm-<version>-linux-x86_64` and `rsh-twin-agent-<version>-linux-x86_64`. Add
Firecracker, whose digest role `twin_slots` holds:

```sh
curl -fL -o deploy/ansible/artifacts/firecracker-v1.19.0-x86_64.tgz \
  https://github.com/firecracker-microvm/firecracker/releases/download/v1.19.0/firecracker-v1.19.0-x86_64.tgz
```

Copy the image to the farm VM. It holds passwords and private host keys. `BUILD` is the
build machine. The image is unpacked in `next/`, beside the one in use: the agent copies the
disk for each twin it starts, so that one must never be written over.

```sh
ssh BUILD 'sudo tar -C /var/lib/rsh-twin -cSzf - debian' |
  ssh -J rsh-admin@BASTION_ADDRESS -o UserKnownHostsFile=~/.ssh/known_hosts.rsh rsh-admin@10.66.1.10 \
    'sudo rm -rf /var/lib/rsh-twin/next && sudo install -d -m 0755 /var/lib/rsh-twin /var/lib/rsh-twin/next && sudo tar -C /var/lib/rsh-twin/next -xSzf -'
```

Then, on the farm VM, check it and put it in place with one command. `MANIFEST_SHA256` is the
third digest printed above, for `manifest.json`, which lists every file of the image. The
swap happens only if the directory holds exactly the files the manifest lists and every
digest matches, and it is one step: there is no moment with half an image.

```sh
sudo mkdir -p /var/lib/rsh-twin/debian    # the first time there is nothing to swap with
cd /var/lib/rsh-twin/next/debian
echo 'MANIFEST_SHA256  manifest.json' | sha256sum -c &&
  sudo python3 -I -c '
import json, os
listed = json.load(open("manifest.json"))["files"]
there = {os.path.relpath(os.path.join(d, n)) for d, _, names in os.walk(".") for n in names}
if there - {"manifest.json"} != set(listed):
    raise SystemExit(f"listed and there differ: {sorted(there ^ set(listed))}")
for name, f in listed.items():
    print(f["sha256"], " " + name)
' | sudo sha256sum -c &&
  sudo mv -T --exchange /var/lib/rsh-twin/next/debian /var/lib/rsh-twin/debian
```

Check: every line says `OK`, and `sudo ls /var/lib/rsh-twin/debian` shows `manifest.json`,
`kind.yaml`, `twin-net.conf`, `persona.json`, `disk.img`, `vmlinuz`, `initrd.img` and
`host-keys`. If it stops with "listed and there differ" and names most of the files, the
image was built by an older `build.sh`: build it again.

For a later image: run step 11 right after the swap. Until then the agent holds the old
`kind.yaml` and the farm the old host keys, and a twin that cannot start leaves the emulator
to answer. The image you replaced is now in `next/`: the same `mv` puts it back. Remove it
with `sudo rm -rf /var/lib/rsh-twin/next` once the play has passed.

### 10. Secrets and settings

In the secret store, create every path below, as in [bootstrap.md](bootstrap.md) step 2 and
[rotate-keys.md](rotate-keys.md). `<host>` is the inventory name. A missing one stops the
play that reads it.

| Path | For | What |
|---|---|---|
| `pki/log-ca-cert` | both hosts | CA of the log intake |
| `hosts/<host>/log-client-cert` | both hosts: the farm and the bastion | client certificate of off-host logging |
| `hosts/<host>/log-client-key` | both hosts: the farm and the bastion | its key |
| `farm/<host>/hub-key` | the farm | tunnel key of the hub (`rsh-edge genkey`) |
| `farm/<host>/node-token` | the farm | token of the node at the control plane |
| `farm/<host>/nats-publish-creds` | the farm | bus credentials |
| `farm/<host>/s3-access-key-id` | the farm | object store key |
| `farm/<host>/s3-secret-access-key` | the farm | its secret |
| `farm/<host>/recorder-key` | the farm | recording signing seed, 64 hex digits |
| `farm/<host>/log-relay-cert` | the farm | certificate of the sensors' log relay |
| `farm/<host>/log-relay-key` | the farm | its key |
| `pki/control-ca-cert` | the farm | CA of the control plane |
| `pki/bus-ca-cert` | the farm | CA of the bus |
| `pki/sensor-ca-cert` | the farm | CA of the sensors' log certificates |

In `deploy/ansible/inventories/gcp`:

| File | Set |
|---|---|
| `group_vars/all.yml` | `base_ssh_user_ca_public_key` (the line of step 6), `base_log_target_host`, `base_log_target_name`, `base_apt_mirror_url`, `base_apt_security_mirror_url` |
| `group_vars/farm.yml` | `farm_version`, `farm_sha256`, `twin_slots_agent_sha256`, `twin_slots_manifest_sha256` (step 9's three digests), `farm_control_url`, `farm_bus_url`, `farm_trusted_keys` (from `rsh-api --print-signing-key`), `farm_s3_endpoint`, `farm_s3_region` |

### 11. Ansible

Role `farm` with its slots was run once inside a systemd-nspawn machine on arm64 (a second
run changed nothing; slots and agent came back after a reboot), with a stand-in image and no
control plane. `rsh-farm` itself did not start there (the binary at hand was older than the
agent), no twin was started, and nothing ran on x86_64 or on Compute Engine.

```sh
cd deploy/ansible
export RSH_SECRET_BACKEND=vault VAULT_ADDR=https://... VAULT_TOKEN=...
ansible-playbook -i inventories/gcp/hosts.yml playbooks/site.yml --limit bastion
ansible-playbook -i inventories/gcp/hosts.yml playbooks/site.yml --limit farm
```

On later runs, look with `--check --diff` first. On a new host a preview may stop where a
step needs an earlier one.

Check: both plays end with `failed=0`.

### 12. The farm VM

```sh
systemctl is-active rsh-twin-net rsh-twin-agent rsh-farm    # three times "active"
sudo /usr/local/sbin/twin-net.sh check                      # ok: 4 slot(s), rules in place, ...
journalctl -u rsh-twin-agent -n 20
```

Once the farm has its desired state, one warm twin starts. Within two minutes one slot
answers with the image's host key (not run with a real twin):

```sh
for i in 0 1 2 3; do ssh-keyscan -T 3 -t ed25519 10.99.$i.2; done
```

A note from `check` that nothing listens on tcp/19000 means the farm is not running: the
fake internet is part of it.

One source address holds at most half of the slots at once (`twin_slots_quota`, so two here):
past that, a decoy it logs into shows the emulator, not a machine.

### 13. Sensors, a decoy, and a login that ends in a VM

Not run: needs an account.

1. Sensors: [add-sensor.md](add-sensor.md), with the root `deploy/tofu/roots/t1-sensors-gcp`
   in the second project. The sensor image must carry cloud-init; building and importing it
   for Compute Engine was not tried. Add their addresses to `z0_sensor`, regenerate, apply
   and converge again.
2. In the control plane, an SSH decoy whose service descriptor has a `twin_shell` block and
   presents the image's host keys (`host_keys` naming `twin-ed25519`, `twin-ecdsa` and
   `twin-rsa`: [the SSH service](../../crates/rsh-farm/src/services/ssh/README.md)), and a
   honey account that is also an account of the twin's persona.
3. [pre-exposure-checklist.md](pre-exposure-checklist.md), signed.
4. From outside: `ssh <honey account>@<sensor address>`.

Check: the console shows the login, the commands and a twin attached to the session; a
connection out from the shell reaches nothing real. If it shows the twin as unavailable, the
emulator answered: see the reason in that event and the agent's journal.

Then drill the stop, as [kill-switches.md](kill-switches.md) says:

```sh
ansible-playbook -i inventories/gcp/hosts.yml playbooks/kill-switch.yml -e kill_scope=zone
ansible-playbook -i inventories/gcp/hosts.yml playbooks/kill-switch.yml -e kill_scope=clear
```

## What the control plane must accept

No NetworkPolicy is generated for this environment (`outputs: [nft, cloud]`): open these on
the Kubernetes machine yourself, from these two addresses only.

| From | Port (tcp) | Service |
|---|---|---|
| farm VM | 8443 | node gateway (desired state, kill switches) |
| farm VM | 4222 | NATS |
| farm VM | 6514 | log intake (host telemetry and the sensors' relay) |
| farm VM | 4317 | metrics |
| bastion | 10443 | console gateway |
| bastion | 443, 6443 | Kubernetes API |
| bastion | 6514, 4317 | log intake, metrics |

The farm also writes to the object store (443). Every one of these carries its own
credential and TLS.

## Stop, start, remove

Not run: needs an account.

- Stop: `gcloud compute instances stop farm-1 --zone=europe-west1-b --project=PROJECT`. Twins
  die with it. Disks and reserved addresses are still billed.
- Start: `gcloud compute instances start` with the same flags. Slots, agent and farm start at
  boot.
- Stop the twins only, keep the farm answering with the emulator:
  `sudo systemctl start rsh-twin-contain.service` on the farm VM. It lasts: a restart of the
  farm, a converge and a reboot leave the twins down until an operator lifts it
  ([kill-switches.md](kill-switches.md)). A failed slot check does the same by itself.
- Remove: export what you must keep ([evidence-export.md](evidence-export.md)), then turn off
  deletion protection on both VMs and destroy:

```sh
gcloud compute instances update farm-1 --no-deletion-protection --zone=europe-west1-b --project=PROJECT
gcloud compute instances update bastion-1 --no-deletion-protection --zone=europe-west1-b --project=PROJECT
tofu -chdir=deploy/tofu/roots/core-gcp destroy
```

The state bucket and the project are yours to delete afterwards.

## Upgrade

[farm-upgrade.md](farm-upgrade.md). In short: new binaries in `deploy/ansible/artifacts/`,
new `farm_version` and digests, a new image if the persona or Debian changed (step 9: unpack
beside, check, swap; then its digest in `twin_slots_manifest_sha256`), then `site.yml --limit
farm`. Debian's security updates come through
your mirror; reboots are yours to plan.

## Known gaps

- Twins and farm share a VM (above).
- No LUKS: no role sets it up. Compute Engine encrypts disks at rest with its own keys, and
  the data disk is labelled `encryption=google-managed`. The recordings on it hold what intruders typed, passwords
  included: decide with your DPO whether that is enough.
- A farm with twins has no fetch egress host: `farm_fetch_proxy` is refused.
- The farm's account can query Google's resolver (169.254.169.254, port 53), which answers
  for public names: a process that took over the farm could send data out in the queries. The
  farm needs the resolver for its own names, so no firewall rule of the VM closes it
  ([zones](../zones/README.md)).
- Not tried: x86_64, Secure Boot with nested virtualisation, the sensor image on Compute
  Engine, the control plane reached across the internet.
