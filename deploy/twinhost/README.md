# Twin host for Firecracker twins

`twin-net.sh` makes the network slots a Firecracker twin runs in, and proves that they hold.
The image comes from [`twins/debian`](../../twins/debian/README.md); the driver that starts the
VMs is [rsh-twin](../../crates/rsh-twin/README.md)'s `firecracker` driver.

## A slot

Slot `i` (0 to 63), with the default prefix `rshtw` and range `10.99.0.0/16`:

| | |
|---|---|
| Namespace | `rshtw<i>` |
| Tap | `tap0` in the namespace, owned by the slot's own uid (`TAP_UID` + `i`) and the jailer's gid, holding the guest's gateway address |
| Link to the host | veth `rshtw<i>` (`10.99.<i>.1/30`) and `up0` in the namespace (`10.99.<i>.2/30`) |
| In | a connection to `10.99.<i>.2` on a service port reaches the guest; the guest sees its gateway as the source |
| Out: TCP | every connection, to any address, ends at the fake internet's listener on the host, which learns the destination asked for |
| Out: DNS | UDP and TCP port 53 end at the fake internet too |
| Out: the rest | other UDP and ICMP are dropped. Nothing is forwarded to another network or slot |
| ARP | the namespace answers the guest asking for its gateway, and no other request |

The guest is configured the same in every slot (the persona's address). `10.99.<i>.2` is how
the host tells the twins apart. IPv6 is off.

## A twin host from an empty Debian 13 machine

It needs `/dev/kvm` (a physical machine, or a VM with nested virtualisation). As root, in a
checkout of this repository:

```sh
# 1. Packages
apt-get install nftables iproute2 util-linux conntrack python3-yaml mmdebstrap fdisk e2fsprogs \
  openssh-client sshpass debian-archive-keyring curl

# 2. Firecracker and jailer 1.19.0, checked
a=$(uname -m); v=1.19.0
curl -fsSLO https://github.com/firecracker-microvm/firecracker/releases/download/v$v/firecracker-v$v-$a.tgz
sha256sum -c --ignore-missing <<'EOF'
73ff6d342a3a318c8c233325dbcbc422ee40713ea174d53c190bf76cd2f6d19d  firecracker-v1.19.0-aarch64.tgz
400ed33374acad0ab938d0462bfcc4b86a972ea0ae36c8caaab2cf9dc9df5d4a  firecracker-v1.19.0-x86_64.tgz
EOF
mkdir -p /opt/fc && tar -xzf firecracker-v$v-$a.tgz -C /opt/fc --strip-components=1
install -m 755 /opt/fc/firecracker-v$v-$a /usr/local/bin/firecracker
install -m 755 /opt/fc/jailer-v$v-$a /usr/local/bin/jailer

# 3. The jailer's group, which may read the images. The slots' users (below) need no entry.
groupadd --gid 65010 rsh-jail

# 4. The image (for this machine's architecture)
twins/debian/build.sh twins/debian/personas/illustrative-jump-01.yaml /var/lib/rsh-twin/debian
twins/debian/check.sh /var/lib/rsh-twin/debian

# 5. The slots
install -m 755 deploy/twinhost/twin-net.sh /usr/local/sbin/
install -d /etc/rsh
install -m 644 deploy/twinhost/twin-net.conf /etc/rsh/
#    edit /etc/rsh/twin-net.conf: SLOTS, and the lines of /var/lib/rsh-twin/debian/twin-net.conf
install -m 644 deploy/twinhost/rsh-twin-net*.service deploy/twinhost/rsh-twin-net-check.timer \
  /etc/systemd/system/
systemctl daemon-reload
systemctl enable rsh-twin-net-check.timer
systemctl enable --now rsh-twin-net.service
```

Then, on the same machine:

- **The fake internet.** rsh-fakenet must listen where the slots redirect to: merge
  [`fakenet-listen.yaml`](fakenet-listen.yaml) into the farm's `fakenet.config`. Without it
  twins reach nothing; `twin-net.sh check` says so in a note.
- **The driver.** For a farm that must have no privilege, install [the twin agent](#the-twin-agent)
  and give it the slots. Otherwise (the farm runs as root: development and tests), put the
  output of `twin-net.sh slots` under `twins.driver.config`, with
  `jailer: { uid: 65010, gid: 65010 }` (each slot's `uid` replaces the first), and the image's
  `kind.yaml` under `twins.pool.kinds`. Set the pool's `timeouts.ready_ms` to 120000: the
  shipped image answers 8 to 9 s after its start on an idle host, and up to 67 s was seen
  under the driver on a host short of free memory (the default is 60000).
- **The host firewall.** A firewall with a drop policy must accept what comes from `rshtw*` to
  TCP 19000 and UDP 19053. The zone ruleset does, once the environment has the slots (below).
  Do not begin `/etc/nftables.conf` with `flush ruleset` (see Known gaps).

## `twin-net.sh`

```
twin-net.sh [-c CONFIG] up|down|check|reload|slots     # CONFIG: /etc/rsh/twin-net.conf
```

- `up` records what it makes under `/run/rsh-twin-net/` (root only), loads the host's rules
  before any link exists, then each slot's rules before its interfaces come up. Any failure
  takes everything down. Run again, it does nothing if `check` passes, and rebuilds if not.
- `down` works from that record and needs no usable configuration (without a record: the
  default prefix and every loaded `rsh_slots_*` table). Links go first, rules last.
- `check` compares the rules as loaded with what they should be (host and each slot), the
  interfaces, addresses, routes, tap owners, routing rules, IPv6 and the connection timeouts.
  It exits 1 on any difference. A host table that is missing or changed it restores, as below.
- `reload` is `check` for a unit: whatever cannot be put right takes everything down.
- `slots` prints the driver's `slots:` list, with each slot's `uid`.

`up`, `check` and `reload` run `down` when the configuration cannot be read, and `check` and
`reload` also when it is not the one the slots were made with (`PREFIX`, `RANGE`, `SLOTS`).

**Restoring the host table** cuts before it loads: the slots' links go down, the rules are
loaded, this machine's TCP sockets to `RANGE` are destroyed, its connection tracking entries
of `RANGE` and everything each slot tracks are deleted, and the links come up again. A
connection opened while the rules were missing does not go on. The twins survive; if any step
fails, every slot is taken down.

| Key | Default | Meaning |
|---|---|---|
| `SLOTS` | 4 | 1 to 64 |
| `PREFIX` | `rshtw` | names of namespaces and links; rules match `<PREFIX>*` |
| `RANGE` | `10.99.0.0/16` | the host side of the slots |
| `GUEST_ADDRESS`, `GUEST_PREFIX`, `GATEWAY` | none, 24, none | the image's persona |
| `SERVICE_PORTS` | 22 | ports reachable from outside the slot, comma separated |
| `TAP_UID`, `TAP_GID` | 65010 | slot `i`'s user is `TAP_UID` + `i`; the group is one for all |
| `FAKENET_TCP_PORT`, `FAKENET_DNS_PORT` | 19000, 19053 | the fake internet's listeners |
| `RELAY_SOURCES` | empty | other machines (the farm) that may reach the service ports |
| `MAX_CONNECTIONS` | 512 | open connections a guest may hold (0: no limit) |
| `NEW_CONNECTIONS_PER_SECOND`, `NEW_CONNECTIONS_BURST` | 50, 1000 | new connections a guest may open, after a burst |

**The users taken** are `TAP_UID` to `TAP_UID` + `SLOTS` − 1: 65010 to 65013 with the
defaults, up to 65073 with 64 slots. They have no passwd entry; give none of them to anything
else. A range that reaches 65534 or 65535, or leaves 32 bits, is refused. The images are
`root:TAP_GID` 0640.

With `RELAY_SOURCES` empty only processes on this machine reach a twin. With it, the named
machines route `RANGE` through this one (`up` then turns on `net.ipv4.ip_forward`), and may
connect to the service ports. A twin can never open a connection to them.

## Connections a twin may cost

A guest opening connections costs the host one tracked entry each. A slot's are bounded by
`MAX_CONNECTIONS` open, plus the burst, plus what closed or unanswered ones keep for 10 s at
the rate: 512 + 1000 + 50 × 10 = **2012**. Open idle connections are dropped after an hour.
64 slots: 128,768, under half of the 262,144 of `net.netfilter.nf_conntrack_max` on the test
VM. `check` warns when the configured slots could need more than half of this machine's limit.

A scanner inside a twin sees its first 1000 connections answered at once, then 50 new ones a
second; the rest of its SYNs are lost, as on a filtered path. These limits are on what a guest
opens, not on what it sends.

## The rules

A packet is never accepted only because it belongs to a connection: every `established` rule
also asks which side opened it.

- **Host, table `inet rsh_slots_<PREFIX>`.** From a slot: UDP 53 and all TCP are redirected to
  the two listeners, before any other redirect; only that, and replies to what this machine
  opened to a service port, reaches the host; nothing is forwarded except replies to the relay
  sources. To a slot: the relay sources. From other interfaces the two listeners are closed.
  A `drop` here holds whatever other tables accept.
- **Host, routing rules.** `iif <veth> unreachable`, preference 0, after the `local` table: no
  packet of a twin is routed onwards even if every firewall table is gone. Replies to relay
  sources are excepted. Rules added later come after these, with a preference or without one
  (a VPN's), and `ip rule flush` keeps them. `up` and `check` refuse a rule that is before
  them and could match a slot's traffic.
- **Slot, table `inet rsh_slot`.** Service ports in (DNAT to the guest), TCP and DNS out
  (source rewritten to `10.99.<i>.2`), everything else dropped, the namespace itself closed.
  The gateway answers DNS only; the slot's own address answers like any other.
- **Slot, table `arp rsh_slot_arp`.** The guest asking for its gateway, and nothing else.

The slots' rules do not depend on the host's firewall.

## The units

`rsh-twin-net.service` runs `up` then `check`; it is active only if the check passed, and
stopping or failing it runs `down`. A failed reload stops it. `rsh-twin-net-check.timer` runs
`check` every 30 s while the service is active; a failed check stops the service, which
removes the slots. The service follows a reload or restart of `nftables.service`.

The check unit fails when `check` finds something, or runs for more than 3 minutes
(`TimeoutStartSec=`; role `twin_slots` then contains the twins). It does not fail when it is
stopped while it runs (`SuccessExitStatus=SIGTERM`, which systemd does not assume for a
oneshot), nor when it is started often (`StartLimitIntervalSec=0`).

**Stop the slots before you change them.** The next check takes slots down, as a failure,
when `twin-net.conf` or `twin-net.sh` is not what made them: `systemctl stop
rsh-twin-net.service`, edit, start it again. The role does this itself.

`down` does not stop the Firecracker processes. They go on, cut off, until the driver destroys
them.

## The twin agent

`rsh-twin-agent` ([rsh-twin](../../crates/rsh-twin/README.md#the-twin-agent)) is the one root
process of the twin path: it boots and destroys the twins for a farm that has no privilege.
After the steps above, as root:

```sh
# Built from crates/rsh-twin, for this machine.
cargo build --release -p rsh-twin --bin rsh-twin-agent
install -m 755 target/release/rsh-twin-agent /usr/local/bin/
#    write /etc/rsh/twin-agent.yaml (below)
install -m 644 deploy/twinhost/rsh-twin-agent.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now rsh-twin-agent.service
```

Install it from the release of `rsh-farm`, and restart both after an upgrade: with another
version of the agent the farm serves without twins (alert `RshTwinAgentAway`).

```yaml
# /etc/rsh/twin-agent.yaml
socket: { path: /run/rsh-twin-agent/agent.sock, group: 65533, mode: "0660", allow_uids: [65533] }
driver:
  kind: firecracker
  config:
    firecracker_binary: /usr/local/bin/firecracker   # the default is under /usr/bin
    runtime_dir: /run/rsh-twin                       # the unit's RuntimeDirectory
    enable_pci: true
    slots:                                           # what `twin-net.sh slots` lists
      - { netns: /run/netns/rshtw0, tap: tap0, address: 10.99.0.2, uid: 65010 }
    jailer:
      jailer_binary: /usr/local/bin/jailer           # the default is under /usr/bin
      chroot_base_dir: /srv/rsh-jail                 # the unit's ReadWritePaths
      uid: 65010
      gid: 65010
kinds_files: [/var/lib/rsh-twin/debian/kind.yaml]
abandon_after_secs: 120
```

The farm runs as uid 65533 and has
`twins.driver: { kind: agent, config: { socket: /run/rsh-twin-agent/agent.sock } }`. The spec
of each of its kinds must equal the agent's, with the same limits or lower ones; another is
refused. The fake internet stays in the
farm. Boot order: nftables, `rsh-twin-net`, `rsh-twin-agent`, `rsh-farm`.

### What the unit may do, and what for

The limits hold the jailer and the VMMs too: they are the unit's children.

**These settings are not a wall around the agent.** Code that runs in the agent, or in the
jailer before it has dropped its privileges, is root on this host: with `CAP_SYS_ADMIN`,
`@mount` and `CAP_SYS_PTRACE` it writes where it likes through `/proc/1/root`, remounts `/`
read-write and freezes other services. The settings guard against mistakes and narrow the ways
in. What keeps a farm that has been taken over out of the host is the protocol: the farm
chooses one of the agent's own kinds, with its limits or lower ones, and an id, and gives no
path, command or argument.

| Capability | For |
|---|---|
| `CAP_SYS_ADMIN` | the jailer's mount namespace and new root, and joining the slot's network namespace |
| `CAP_MKNOD` | the device nodes the jailer makes in each jail |
| `CAP_SETUID`, `CAP_SETGID` | the jailer becoming the slot's user and the jail's group |
| `CAP_CHOWN` | the socket's group (the farm's), and the jail's files given to the slot's user |
| `CAP_DAC_OVERRIDE` | reading and writing in a jail whose files belong to the slot's user |
| `CAP_FOWNER` | the jailer setting the mode of a folder of the jail that is not root's |
| `CAP_KILL` | ending a VMM, which runs as another user |
| `CAP_SYS_PTRACE` | at start, finding a VMM an earlier run left (`/proc/<pid>/root` of another user) |

| Setting | Effect, and what follows from it |
|---|---|
| no `User=` | with one, even `root`, systemd takes `CAP_SETUID` from a service that has a system call filter, and the jailer fails |
| `ProtectSystem=strict`, `ReadWritePaths=-/srv/rsh-jail` | a mistake writes only to the jail, the two runtime directories, `/proc`, `/sys` (the cgroups) and `/dev`; code run as root in the unit is not held by it (above). The jail is then a mount of its own, so the kernel and initrd are **copied** into each jail, not linked: a VMM is never given the originals |
| `ProtectHome`, `PrivateTmp` | the images, kinds files and configuration cannot be under `/home`, `/root`, `/tmp` or `/var/tmp` |
| `DevicePolicy=closed`, `DeviceAllow` | `/dev/kvm`, `/dev/net/tun`, `/dev/userfaultfd` only, with `m` because the jailer makes the nodes |
| `SystemCallFilter=@system-service @mount` | the jailer mounts; other calls get `EPERM` |
| `RestrictNamespaces=mnt net` | the two the jailer uses |
| `RestrictAddressFamilies=AF_UNIX AF_INET` | the socket and Firecracker's API socket; the health checks |
| `IPAddressDeny=any`, `IPAddressAllow=10.99.0.0/16` | health checks of the slots only. **Change it with `RANGE`** |
| `NoNewPrivileges`, `ProtectKernel*`, `ProtectClock`, `ProtectHostname`, `LockPersonality`, `MemoryDenyWriteExecute`, `RestrictRealtime`, `RestrictSUIDSGID`, `SystemCallArchitectures=native` | restrictions nothing needs an exception from |
| no `ProtectControlGroups=private` | tried, and no twin boots: systemd roots the cgroup namespace at the agent's own `supervisor` group, which has no controller to give a twin |
| `Delegate=yes`, `DelegateSubgroup=supervisor`, `Slice=-.slice` | the twins' cgroups are under the unit's, beside the agent's. The jailer names them from the root of the hierarchy, hence the slice |
| `KillMode=mixed`, `TimeoutStopSec=90s` | SIGTERM reaches the agent alone, which destroys every twin; what is left is killed. VMMs of an agent that dies are killed with the unit |
| `RuntimeDirectoryPreserve=yes` | the next agent finds, and removes, what this one left |
| `Restart=always`, `StartLimitIntervalSec=0` | it comes back however often it fails; the farm serves decoys meanwhile |
| `PartOf=rsh-twin-net.service` | slots taken down, or made again, take their twins with them |
| `OOMPolicy=continue`, `TasksMax`, `LimitNOFILE` | a twin at its memory limit does not stop the unit; room for the VMMs |

### Verified and not verified

Run in the Mac's KVM VM (Debian 13 arm64, systemd 257, Firecracker 1.19.0) under this unit,
with its name and paths changed, in a network namespace, and the client as uid 65533: the
[`twins/debian`](../../twins/debian/README.md) twin booted, an SSH login with a persona account,
pause (logins time out) and resume, destroy, `kill -9` of the agent (systemd ends the VMM, the
next start removes its jail and runtime directory), the same with `KillMode=process` (the next
start kills the surviving VMM), stop with a running twin, abandonment. Nothing was left after
any of them. A user that is not allowed was refused. From inside the unit's cgroup an address
outside the allowed range was not reached. Each capability was taken away in turn, and so were
`/dev/userfaultfd`, the devices' `m`, `@mount` and the network namespace: without any of those
kept, a twin did not boot, end or get swept up. With exactly these settings, a command run by
the unit was refused a direct write, then wrote through `/proc/1/root`, remounted `/`
read-write and froze another service.

Not verified: a real twin host, its boot order, and this unit with `rsh-farm` beside it; amd64;
several twins at once; restoring from a snapshot.

## Beside `deploy/zones`

The slots have their own table, whatever the host's firewall is. The zone ruleset of the same
host (`deploy/zones`) has a drop policy and must let the slots' traffic through: with
`twin_slots` in the environment file it holds the flows from each slot to the fake internet's
two listeners and from the host to the service ports, and nothing else to or from a slot. The
two tables work together (`test_twin_net.py` loads both). The Ansible role `twin_slots`
([`deploy/ansible`](../ansible/README.md)) installs what this page does by hand, and refuses a
host whose ruleset has no slots.

## Tests

```sh
sudo python3 deploy/twinhost/tests/test_twin_net.py -v     # 27 tests, a little over 2 minutes
sudo python3 deploy/twinhost/tests/test_check_unit.py -v   # 4 tests, real systemd, no slot touched
```

The test makes its own namespaces: a host where `twin-net.sh` runs, an "internet" and a farm
beside it, a stand-in for the fake internet, and a guest wired to each slot's real tap. It
checks what the sections above say, with the listeners up and down, after tampering and
`nft flush ruleset`, with a broken configuration (through the script, and by running the
units' commands in systemd's order), beside the generated zone ruleset, after a failed `up`,
and after `down`. It needs `nft`, `ip`, `nsenter`, `ping`, `ss`, `conntrack`, and
`python3-yaml` for the zone test. `twins/debian/check.sh` checks the same path with a real
Firecracker guest.

## Verified and not verified

Run on Debian 13 arm64 in the Mac's KVM VM: the 27 tests, and `check.sh` (a real guest's TCP
arrived with its destination and the source `10.99.0.2`, its DNS was answered). The units were
also run once by hand under systemd there, confined to a network namespace: start, reload, a
firewall flushed just after a check and restored 29 s later, a broken configuration caught by
the timer and by a reload, a failed start over left-over links, stop. No link was left in any
of the failures. That is not a test in the repository.

Not verified: a real twin host and its boot order; nested virtualisation on a cloud VM (on
Google Compute Engine it is an option of the instance); amd64; Docker on the same host; a VPN
on the same host (a rule of the kind `wg-quick` adds was used); a farm on a second machine (a namespace stood in for it);
rsh-fakenet behind the redirect (a stand-in listened; `fakenet-listen.yaml` was parsed and
validated with rsh-fakenet's types, except the Linux-only `netfilter` mode).

## Known gaps

- **`nft flush ruleset` on the host.** Until the next check (30 s, and up to 1 s of the
  timer's accuracy), a twin can reach whatever this machine itself listens on. Nothing is
  forwarded meanwhile and the slot's own rules stay. The check then drops those connections.
  Debian's stock `/etc/nftables.conf` begins with that command; a reload of
  `nftables.service` is followed at once.
- A routing rule of preference 0 that exists when `up` runs, and could match a slot, is
  refused: a VPN started while the slots were up is one at the next restart. Give its rules
  a preference, or start it after the slots.
- A machine that moved the `local` routing rule behind preference 0 (some VRF setups) delivers
  nothing from a twin to the listeners.
- The fake internet learns the destination of TCP, not of UDP DNS: its events do not say
  which resolver a twin asked.
- IPv4 only.
- No limit on bandwidth here; `bandwidth_kbit` of the kind is for the driver.
