# Debian 13 twin (Firecracker)

A real Debian 13 virtual machine for an SSH decoy. The farm logs into it with the password the
intruder used and relays the session. Each twin boots its own writable copy of the disk in one
network slot of [`deploy/twinhost`](../../deploy/twinhost/README.md), and is thrown away after.

Unlike the other twins this is not a container image, and the disk holds the persona: names,
accounts, passwords and SSH host keys.

## Use

```sh
# on a Debian 13 machine, as root, for that machine's architecture
apt-get install mmdebstrap fdisk e2fsprogs python3-yaml debian-archive-keyring
twins/debian/build.sh twins/debian/personas/illustrative-jump-01.yaml /var/lib/rsh-twin/debian

# boots the result with Firecracker and checks it over SSH (needs /dev/kvm, firecracker,
# nftables, openssh-client, sshpass, python3-yaml)
twins/debian/check.sh /var/lib/rsh-twin/debian

# the persona loader
python3 -m unittest discover -s twins/debian/tests
```

`build.sh` needs the network to reach `snapshot.debian.org`. It took about a minute on the
Mac's KVM host (`lab/kvm`). Settings, by environment: `SNAPSHOT` (another date of
snapshot.debian.org), `INSTALL_DIR` (where the output will live, for the paths in
`kind.yaml`), `JAIL_GID` (the group that may read `disk.img`; default 65010, the jailer's).

## Output

| File | What it is |
|---|---|
| `vmlinuz` | the guest kernel, from the image's own `/boot` |
| `initrd.img` | its initrd, from the same `/boot` |
| `disk.img` | GPT, one ext4 root (`/dev/vda1`), sparse; 8 GiB virtual and about 650 MB real for the shipped persona |
| `kind.yaml` | the entry for `twins.pool.kinds` of a farm: driver `firecracker`, boot source, private writable root, network set up by the guest |
| `host-keys/` | the image's SSH host keys (`ssh_host_{rsa,ecdsa,ed25519}_key` and `.pub`), mode 0600. **Secret** |
| `manifest.json` | snapshot date, kernel, every package with its version, the digest of the persona source, and the digest and size of every other file of this directory (`files`, by path). `deploy` refuses a directory that does not hold exactly those |
| `persona.json` | the checked persona, passwords included, mode 0600 |
| `twin-net.conf` | `GUEST_ADDRESS`, `GUEST_PREFIX`, `GATEWAY`, `SERVICE_PORTS` for the slots |

## With the farm

- **Accounts.** The persona's accounts and passwords must be those of the farm's persona of the
  decoy, or an intruder's login works on the farm and fails in the VM. A test holds the shipped
  persona to `deploy/compose/catalog`'s `jump-01`.
- **Host keys.** The farm should present the VM's keys. Put each private key of `host-keys/` in
  the catalogue as `ssh-hostkey/<name>` and name it in the SSH service descriptor:
  `host_keys: [{ type: ssh-ed25519, openssh: <name> }, ...]`
  ([rsh-farm's SSH service](../../crates/rsh-farm/src/services/ssh/README.md)).
  The shipped catalogue generates its own keys: it has to be changed for this.
- **Slots.** The values of `twin-net.conf` go in the twin host's configuration.
- **Boot time.** `kind.yaml` asks for 2 CPUs and 1 GiB (`limits.cpu_millis: 2000`). Set the
  pool's `timeouts.ready_ms` to 120000: the VM answers 8 to 9 s after its start on an idle
  host; up to 67 s was seen under the driver on a host short of free memory.
- **Root.** `PermitRootLogin` is Debian's `prohibit-password`. A persona with a root login on
  the farm needs `ssh: { permit_root_login: "yes" }`.

## Persona (`rsh-twin-persona/1`)

See `personas/illustrative-jump-01.yaml`, which is invented (`UNVERIFIED`). An unknown key, a
repeated key or a bad value stops the build.

| Key | Meaning |
|---|---|
| `kind` | the twin kind's name |
| `host` | `hostname`, `fqdn` (hostname first), `timezone`, `locale` (`xx_YY.UTF-8`) |
| `install_date` | when the machine claims to have been installed (UTC). In the past, and not before the build's `SNAPSHOT` date: no machine is older than what is installed on it |
| `network` | `address`, `prefix`, `gateway`, `resolvers`; none inside the twin host's `10.99.0.0/16` |
| `machine` | `vcpus`, `memory_mib`, `disk_gib`, `bandwidth_kbit` |
| `ssh` | `engine_persona` (a captured persona of rsh-proto-ssh, relative to the file), `permit_root_login` |
| `accounts` | `name`, `uid`, `gecos`, `shell`, `primary_group` (optional), `groups`, `password`, `sudo` |
| `root_password` | root's password (for `su`) |
| `motd` | `/etc/motd` |
| `files` | `path`, `owner`, `mode`, `content`. Paths the build writes or removes (`/etc/fstab`, `/etc/machine-id`, apt's and dpkg's directories, …) and paths through a link such as `/bin/` are refused |
| `packages` | installed on top of Debian's `important` set; `openssh-server` is required, the kernel is not listed |

The passwords are honey passwords. They open a VM with no way out and nothing else. Never put
a password that anybody really uses in a persona.

## How it is made

- Debian from one date of `snapshot.debian.org` (main, updates, security), checked with the
  build host's Debian archive key. `mmdebstrap`, variant `important`, then the persona's
  packages and `linux-image-cloud-<arch>`.
- The build fails unless `sshd -V` reports the version of the engine persona's banner
  (`SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4` for the shipped one).
- Network: `systemd-networkd` with a static address, as a Debian cloud image; `ifupdown` is
  removed. Nothing about the network is on the kernel command line, there is no cloud-init, and
  boot does not wait for the network.
- sshd: password logins, `UseDNS no`, and no per-source penalty for the gateway
  (`PerSourcePenaltyExemptList`). Every login and every health check comes from that one
  address; without the line, OpenSSH 10 shuts it out after some 17 connections that leave
  without logging in.
- apt is left with `deb.debian.org` and `security.debian.org`. The package lists of the
  snapshot date stay, under those names, as on a machine that has run `apt update`.
- Host keys, `machine-id` and the random seed are new in every build. Build logs and caches
  are removed. The build fails if the build host's name is found under `/etc` or `/var`.

## Two builds of the same persona

The same: the package list (244 packages with their versions) and the kernel. Different: host
keys, `machine-id`, random seed, file system and partition UUIDs, password hash salts, file
times, and therefore `initrd.img` and `disk.img` as bytes. A later security fix needs a later
`SNAPSHOT`.

## What an intruder can notice

- It has just booted: `uptime` says minutes, logs start at boot, `last` shows few logins, there
  is no shell history, `/var/log` has no old files. The farm's own command engine may claim a
  different boot time.
- No trace of an installation or of upgrades: `dpkg.log` and the apt history are empty.
- File dates are set by the build: package files keep the package's dates, all before the
  install date, and what the build wrote says the install date. No file is older than what it
  was made from. The inode change times were written with `debugfs`, not lived.
- The machine looks installed a few days before its image was built: it cannot say it was
  installed months ago and upgraded since, having no such history. The farm's persona of
  `jump-01` still says 2025-11-02.
- `/etc/ssh/sshd_config.d/10-access.conf` names the gateway in `PerSourcePenaltyExemptList`,
  and the journal keeps a `Connection closed by 10.20.4.1` line for every health check
  (`[preauth]`, one per probe). Root in the twin can read both.
- `systemd-detect-virt` prints `none` on arm64 Firecracker (x86 would say `kvm`: not run).
  The PCI bus has virtio devices only, and there is no firmware or DMI to read.
- `/proc/cmdline` ends with `earlycon=uart,mmio,…`, which Firecracker adds.
- No cloud provider: no cloud-init, no metadata service, no guest agent.
- All twins of one image share `machine-id`, host keys and disk contents.
- Every TCP connection the machine opens succeeds, to any address: the fake internet answers.
  UDP other than DNS and ICMP are dropped, so `ping` and NTP fail.

## Verified and not verified

Verified on arm64 with Firecracker 1.19.0 (`--enable-pci`) in the Mac's KVM VM, by
`check.sh`: boot with no failed unit (about 4 s to userspace, first SSH login 7 to 9 s after
the VM starts, on an idle host), password logins (every account, and every `ssh` account of
the farm's persona), 60 connections that leave at once followed by a login from the same
address, a wrong password refused, `sudo`, `su`, `useradd`, `chpasswd`, `userdel`, writing
files, sftp and scp, `sftp-server` run as a command, apt's configuration, sshd's version,
address, route, resolvers, time zone, locale, disk size, the dates of the initrd, dpkg's lists
and the home directories, the three host keys, nothing naming the platform in `dmesg`, files
or journal, `last`, TCP and DNS arriving at a stand-in on the host, and `reboot` ending the VM.
`kind.yaml` was loaded and validated with the pool's types of rsh-twin's Firecracker branch.

Not verified:

- **amd64.** Not built or booted. Only the kernel unpacking was run, on Debian's amd64 cloud
  kernel 6.12.117: Firecracker recommends an ELF `vmlinux` on x86, so `build.sh` takes it out
  of the `bzImage`. `check.sh` must pass on an x86 host before such an image is used.
- Behind the farm's SSH bridge, under rsh-twin's Firecracker driver, and under the jailer.
- `apt-get update` and `install` from inside a twin: there is no way out; what they see is what
  the fake internet serves.
- The persona is invented. It copies no real jump host.

## Known gaps

- One service: SSH.
- No history, mail or old logs are planted.
- `limits.max_pids` in `kind.yaml` describes the pool's limit; nothing inside the VM sets it.
