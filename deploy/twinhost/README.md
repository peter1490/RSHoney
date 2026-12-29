# Twin host for Firecracker twins

`twin-net.sh` makes the network slots a Firecracker twin runs in, and proves that they hold.
The image comes from [`twins/debian`](../../twins/debian/README.md); the driver that starts the
VMs is [rsh-twin](../../crates/rsh-twin/README.md)'s `firecracker` driver.

## A slot

Slot `i` (0 to 63), with the default prefix `rshtw` and range `10.99.0.0/16`:

| | |
|---|---|
| Namespace | `rshtw<i>` |
| Tap | `tap0` in the namespace, owned by the jailer's uid and gid, holding the guest's gateway address |
| Link to the host | veth `rshtw<i>` (`10.99.<i>.1/30`) and `up0` in the namespace (`10.99.<i>.2/30`) |
| In | a connection to `10.99.<i>.2` on a service port reaches the guest; the guest sees its gateway as the source |
| Out: TCP | every connection, to any address, ends at the fake internet's listener on the host, which learns the destination asked for |
| Out: DNS | UDP and TCP port 53 end at the fake internet too |
| Out: the rest | other UDP and ICMP are dropped. Nothing is forwarded to another network or slot |

The guest is configured the same in every slot (the persona's address). `10.99.<i>.2` is how
the host tells the twins apart. IPv6 is off.

## A twin host from an empty Debian 13 machine

It needs `/dev/kvm` (a physical machine, or a VM with nested virtualisation). As root, in a
checkout of this repository:

```sh
# 1. Packages
apt-get install nftables iproute2 util-linux python3-yaml mmdebstrap fdisk e2fsprogs \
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

# 3. The jailer's user
groupadd --gid 65010 rsh-jail
useradd --uid 65010 --gid 65010 --no-create-home --shell /usr/sbin/nologin rsh-jail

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
- **The driver.** Put the output of `twin-net.sh slots` under `twins.driver.config`, with
  `jailer: { uid: 65010, gid: 65010 }`, and the image's `kind.yaml` under `twins.pool.kinds`.
- **The host firewall.** A firewall with a drop policy must accept what comes from `rshtw*` to
  TCP 19000 and UDP 19053. The zone ruleset does, once the environment has the slots (below).
  Do not begin `/etc/nftables.conf` with `flush ruleset` (see Known gaps).

## `twin-net.sh`

```
twin-net.sh [-c CONFIG] up|down|check|reload|slots     # CONFIG: /etc/rsh/twin-net.conf
```

- `up` loads the host's rules before any link exists, then each slot's rules before its
  interfaces come up. Any failure takes everything down. Run again, it does nothing if `check`
  passes, and rebuilds if it does not.
- `down` removes every slot (0 to 63) of the prefix and every rule.
- `check` compares the rules as loaded with what they should be (host and each slot), the
  interfaces, addresses, routes, tap owner, routing rules and that IPv6 is off. It exits 1 on
  any difference.
- `reload` loads the host's rules again.
- `slots` prints the driver's `slots:` list.

| Key | Default | Meaning |
|---|---|---|
| `SLOTS` | 4 | 1 to 64 |
| `PREFIX` | `rshtw` | names of namespaces and links; rules match `<PREFIX>*` |
| `RANGE` | `10.99.0.0/16` | the host side of the slots |
| `GUEST_ADDRESS`, `GUEST_PREFIX`, `GATEWAY` | none, 24, none | the image's persona |
| `SERVICE_PORTS` | 22 | ports reachable from outside the slot, comma separated |
| `TAP_UID`, `TAP_GID` | 65010 | the jailer |
| `FAKENET_TCP_PORT`, `FAKENET_DNS_PORT` | 19000, 19053 | the fake internet's listeners |
| `RELAY_SOURCES` | empty | other machines (the farm) that may reach the service ports |
| `MAX_CONNECTIONS` | 512 | open connections a guest may hold (0: no limit) |

With `RELAY_SOURCES` empty only processes on this machine reach a twin. With it, the named
machines route `RANGE` through this one (`up` then turns on `net.ipv4.ip_forward`), and may
connect to the service ports. A twin can never open a connection to them.

## The rules

- **Host, table `inet rsh_slots_<PREFIX>`.** From a slot: UDP 53 and all TCP are redirected to
  the two listeners, before any other redirect; only that reaches the host; nothing is
  forwarded except replies. To a slot: replies, and the relay sources. From other interfaces
  the two listeners are closed. A `drop` here holds whatever other tables accept.
- **Host, routing rules.** `iif <veth> unreachable` (preference 10990): no packet of a twin is
  routed onwards even if every firewall table is gone. Replies to relay sources are excepted
  (10989).
- **Slot, table `inet rsh_slot`.** Service ports in (DNAT to the guest), TCP and DNS out
  (source rewritten to `10.99.<i>.2`), everything else dropped, the namespace itself closed.
  These rules do not depend on the host's firewall.

## The units

`rsh-twin-net.service` runs `up` then `check`; it is active only if the check passed, and
stopping or failing it runs `down`. `rsh-twin-net-check.timer` runs `check` every 30 s while
the service is active; a failed check stops the service, which removes the slots and ends the
twins with them. The service follows a reload or restart of `nftables.service`.

## Beside `deploy/zones`

The slots have their own table and do not use the generated ruleset for their host rules,
because the zone model cannot say what a slot needs: its redirect of twin traffic keeps the
port and takes all UDP (the listeners would have to be on every port, and UDP other than DNS
would arrive instead of being dropped), and what it generates is the whole host firewall, with
a drop policy. The two tables work together (`test_twin_net.py` loads both). A twin host that
runs the zone ruleset needs, in `deploy/zones/environments/<env>.yaml`:

- `z2_twin.local`: add `10.99.0.0/16`;
- `z2_fakenet.local`: add `10.99.<i>.1/32` for each slot;
- `twin_networks`: add `{ name: rshtw<i>, subnet: 10.99.<i>.0/30, gateway: 10.99.<i>.1 }`.

Two things there do not fit yet:

- The `twin_host` Ansible role makes a bridge for every entry of `twin_networks`. A slot's
  link has the same name: the role must not do that for slot hosts, and should install these
  files.
- The model has no flow from the twin host to a twin, so with the zone ruleset loaded a
  process on the twin host (the twin agent's relay, a health probe) cannot connect to
  `10.99.<i>.2`. A farm on another machine that is in `RELAY_SOURCES` can (flow
  `farm-twin-relay`).

## Tests

```sh
sudo python3 deploy/twinhost/tests/test_twin_net.py -v     # 14 tests, about a minute
```

The test makes its own namespaces: a host where `twin-net.sh` runs, an "internet" and a farm
beside it, a stand-in for the fake internet, and a guest wired to each slot's real tap. It
checks what the slot table above says, with the listeners up and down, after tampering and
`nft flush ruleset`, beside the generated zone ruleset, after a failed `up`, and after `down`.
It needs `nft`, `ip`, `nsenter`, `ping`, and `python3-yaml` for the zone test.
`twins/debian/check.sh` checks the same path with a real Firecracker guest.

## Verified and not verified

Run on Debian 13 arm64 in the Mac's KVM VM: the 14 tests, and `check.sh` (a real guest's TCP
arrived with its destination and the source `10.99.0.2`, its DNS was answered). The units
were run once by hand there, confined to a network namespace: start, reload, a passing check,
slots removed 31 s after a flushed ruleset, a failed start leaving nothing, stop. That is not
a test in the repository.

Not verified: a real twin host and its boot order; nested virtualisation on a cloud VM (on
Google Compute Engine it is an option of the instance); amd64; Docker on the same host; the
jailer in a slot; a farm on a second machine (a namespace stood in for it); rsh-fakenet behind
the redirect (a stand-in listened; `fakenet-listen.yaml` was parsed and validated with
rsh-fakenet's types, except the Linux-only `netfilter` mode).

## Known gaps

- **`nft flush ruleset` on the host.** Until the next check (30 s at most, then `down`), a
  twin can reach whatever the host itself listens on. Nothing is forwarded meanwhile, and the
  slot's own rules stay. Debian's stock `/etc/nftables.conf` begins with that command.
- The fake internet learns the destination of TCP, not of UDP DNS: its events do not say
  which resolver a twin asked.
- IPv4 only.
- No rate limit on the link; `bandwidth_kbit` of the kind is for the driver.
- Changing `PREFIX` while the slots are up leaves the old ones: run `down` first.
