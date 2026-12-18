# rsh-edge

Edge sensor and farm-side tunnel hub for RSHoney.

The **sensor** owns decoy addresses on a network the security team watches. It captures
every IP packet sent to them and delivers each one **unmodified** through WireGuard to a farm
node. It then puts the farm's replies on the wire **exactly as the farm built them**. The
sensor holds no persona and no data. Losing it loses reachability only. The **hub** is the
other end of the tunnel: a library the farm embeds. It authenticates many sensors by key and
exposes a stream of `(sensor, receive time, bytes)` in and `send(sensor, bytes)` out.

```
attacker ──► decoy address ──► sensor (AF_PACKET capture, nft netdev drop)
                                  │  WireGuard (UDP, sensor-initiated)
                                  ▼
                                hub ──► farm (personas, protocol engines)
attacker ◄── reply, byte-identical ◄── sensor (AF_PACKET injection) ◄── hub ◄── farm
```

## Layout

| Path | What |
|---|---|
| `src/packet.rs` | Bounded IPv4/IPv6 classification. Malformed packets are flagged (anomaly bits) and never rejected while the destination is readable. |
| `src/decoy.rs` | Decoy set (addresses and prefixes). Refuses reserved, multicast and loopback ranges. |
| `src/select.rs` | Rendezvous (HRW) choice of the farm node per source: stable, minimal movement. |
| `src/frame.rs` | Inner framing. Data packets travel bare (0 bytes added). Control messages are IPv6 packets from the RFC 6666 discard prefix, next header 253. Packets whose length field disagrees with their length travel in a 42-byte lossless envelope. |
| `src/tunnel.rs` | Sans-IO WireGuard session over `boringtun::noise::Tunn`: state machine, liveness, back-off, roaming detection. |
| `src/path.rs` | Path-capacity probe and verdict (see *Full-size packets*). |
| `src/bpf.rs` | The classic BPF capture filter compiled from the decoy set (portable data; attached on Linux). |
| `src/limit.rs` | Integer token buckets: per-source and global capture caps, reply cap. |
| `src/sensor.rs` | `SensorCore`: the sans-IO sensor (capture → checks → tunnel; tunnel → checks → injection). |
| `src/hub.rs` | `Hub` (sans-IO) and `hub::spawn` (tokio runner on a caller-provided `UdpSocket`). |
| `src/claim.rs` | ARP and neighbour-discovery claiming of explicitly listed addresses, with a probe first and conflict detection. |
| `src/nftables.rs` | Portable netlink message builders and a reply parser for the nftables rules. |
| `src/config.rs`, `src/control.rs` | Serde configuration. Signed desired state (Ed25519) with atomic apply and rollback. |
| `src/heartbeat.rs`, `src/event.rs` | Heartbeat inside the tunnel; typed events and the `EdgeObserver` trait. |
| `src/keys.rs` | Key files (permissions checked, never logged, zeroised on drop). |
| `src/linux/` | Linux runtime: `sys.rs` (the only `unsafe`, audited), `nft.rs`, `privileges.rs`, `runtime.rs`, and `testtools.rs` (feature `test-tools`). |
| `src/main.rs` | `rsh-edge run -c FILE`, `check-config`, `genkey`, `pubkey` (plus `test …` with `test-tools`). |

## Public API sketch

```rust
// Sensor, sans-IO (the Linux runtime is one driver; tests are another).
let core = SensorCore::new(cfg: SensorConfig, key: PrivateKey, env: Arc<dyn Env>, obs: Arc<dyn EdgeObserver>)?;
core.start(&mut io);                                     // io: impl SensorIo
core.on_capture(raw_ip_packet, &mut io) -> CaptureOutcome;
core.on_datagram(node, from, udp_payload, &mut io);
core.on_tick(&mut io) -> Option<Rollback>;               // every 100–250 ms
core.apply(candidate, version, ConfigSource, grace) -> Result<(), Vec<String>>;
trait SensorIo { fn send_datagram(&mut self, node, endpoint, d, df: Option<DfMode>) -> Result<(), IoFailure>;
                 fn inject(&mut self, packet, &PacketInfo) -> Result<(), IoFailure>;
                 fn set_steady_df(&mut self, node, DfMode) {} }

// Linux runtime.
rsh_edge::linux::runtime::run_sensor(path: &Path) -> Result<(), RuntimeError>;

// Hub.
let hub = Hub::new(key, HubConfig { sensors: Vec<SensorEntry>, limits }, env, observer)?;
hub.on_datagram(from, datagram, &mut io);                // io: impl HubIo { send_to, deliver(Inbound) }
hub.send(sensor_id, packet, &mut io) -> Result<(), HubSendError>;
hub.revoke(sensor_id) -> bool;  hub.add_sensor(entry)?;  hub.status() -> Vec<SensorStatus>;
let (handle, mut rx, task) = hub::spawn(hub, tokio_udp_socket);
rx.recv().await -> Option<HubPacket { sensor, received_at, packet, wrapped }>;
handle.send(sensor_id, Bytes) -> Result<(), HubSendError>;   // never waits (drop-newest)
handle.revoke(id).await;  handle.status().await;  handle.shutdown().await;
```

Events (`EdgeEvent`, serde tag `event`) include: `sensor_started/stopped`, `tunnel_up/down`,
`node_change`, `path_report`, `address_claimed`, `address_conflict`, `cap_reached`,
`offload_suspected`, `config_applied/rejected/rolled_back`, and on the hub `sensor_up/down`,
`sensor_roamed`, `sensor_revoked`, `heartbeat`. Counters: `SensorCounters` (drops by
`DropReason`, 18 reasons), `TunnelCounters`, `HubCounters`.

## Configuration (YAML or JSON; unknown fields refused)

```yaml
sensor_id: edge-paris-1
private_key_file: /etc/rsh-edge/sensor.key   # mode 0600 or stricter, checked
decoys: ["198.51.100.20/32", "2001:db8::/120"]
farm_nodes:
  - name: farm-a
    endpoint: "192.0.2.10:51820"
    public_key: "<base64>"
    preshared_key_file: null                 # optional, same permission rules
selection_seed: 0
tunnel:   { persistent_keepalive_secs: 10, dead_after_secs: 35, retry_min_ms: 1000, retry_max_ms: 30000,
            bind: null, pending_queue_packets: 64, pending_max_age_ms: 1000, send_buffer_bytes: 0, recv_buffer_bytes: 0 }
path:     { required_inner_mtu: 1500, allow_outer_fragmentation: true, on_insufficient: refuse,   # or degrade
            probe_timeout_ms: 1000, probe_attempts: 3, search_floor: 576, assume: null,
            reprobe_interval_s: 0 }                              # 0 = never; else 60..=604800
capture:  { interface: eth0, link_min_payload: 46, kernel_drop: true, require_forwarding_disabled: true,
            recv_buffer_bytes: 4194304, max_packet: 0,           # 0 = required_inner_mtu
            socket_filter: false }                               # classic BPF filter on the capture socket
claim:    { addresses: ["198.51.100.20"], probe_count: 3, probe_interval_ms: 1000, probe_wait_ms: 2000, announce: true }
capture_caps: { per_source_pps: 2000, per_source_burst: 4000, ipv4_source_prefix: 32, ipv6_source_prefix: 64,
                source_table_size: 65536, source_idle_secs: 120, global_pps: 50000, global_burst: 100000,
                on_source_cap: { action: drop } }                 # or { action: block, secs: 60 }
reply_caps:   { pps: 20000, burst: 40000, bytes_per_sec: 25000000, byte_burst: 50000000 }
heartbeat:    { interval_secs: 10 }
control: null   # { url: https://…, signing_key: <base64 Ed25519>, ca_file: null, interval_secs: 300,
                #   timeout_secs: 20, max_document_bytes: 262144, apply_grace_secs: 60 }
privileges:   { uid: 65532, gid: 65532 }
max_decoys: 1024
```

`validate()` reports every violation at once: decoys overlapping farm endpoints, claims that are
not single decoy addresses, `dead_after_secs` not above twice the heartbeat interval, and so on.

The **desired state** document is `{"payload": b64(JSON DesiredState), "signature": b64(Ed25519)}`.
The sensor pulls it over HTTPS (rustls with ring, https only, no redirects, no proxy, size
cap); nothing is ever pushed to it. It is verified with `verify_strict` against the pinned
key. The version must increase, the `sensor_id` must match, and an optional `expires_at` is
honoured. It replaces only `decoys`, `farm_nodes`, `selection_seed`, `capture_caps`,
`reply_caps`, `claim` and `path`. The apply is atomic: the nftables batch runs first, then the
core; if the core refuses, the rules are reverted. If no node is up within
`apply_grace_secs`, the previous configuration comes back (`config_rolled_back`).

## How capture and injection work on Linux

* **Capture.** One `AF_PACKET`/`SOCK_DGRAM` socket bound to the capture interface with
  `ETH_P_ALL`. `ETH_P_ALL` taps see a frame in `__netif_receive_skb_core` *before* the netdev
  ingress hook.
* **The kernel never sees decoy packets.** An nftables table `netdev rsh_edge` holds an
  `ingress` chain on the capture device at priority −500, with one rule per decoy entry
  (`meta protocol`, `payload daddr` with a mask for prefixes, `counter`, `drop`). Decoy
  packets are dropped before IP input: no routing, no reassembly, no conntrack, no RST, no
  ICMP, no echo reply. Decoy addresses are never assigned to the kernel; on-link claims are
  answered from user space. The table is created with `NFT_TABLE_F_OWNER` (kernel ≥ 5.12), so
  the kernel deletes it when the sensor's netlink socket closes, even after a crash. Older
  kernels get an ownerless table, deleted on stop and replaced at the next start. The sensor
  refuses to start when forwarding is enabled on the capture interface (defence in depth, and
  a protection when `kernel_drop: false`).
* **Injection.** A second `AF_PACKET`/`SOCK_DGRAM` socket (protocol 0, receives nothing)
  sends each reply to the next-hop MAC with `PACKET_QDISC_BYPASS`. The IP stack is bypassed
  entirely: no TTL change, no checksum rewrite, no fragmentation, no ECN marking by a qdisc.
  The next hop is learned from the source MAC of the frames that carried the attacker's
  packets (a bounded table, 65,536 entries, falling back to the last router seen). Injected
  frames are invisible to local taps (`tcpdump` on the sensor does not show them).
* **Capture filter** (`capture.socket_filter: true`). A classic BPF program built from the
  decoy set (`bpf::capture_filter`) is attached to the capture socket with
  `SO_ATTACH_FILTER` before the bind and replaced atomically when the decoy set changes
  (apply or rollback). It passes ARP, IPv6 neighbour discovery and packets whose destination
  is a decoy, and drops frames the host sent or that were for other hosts, so non-decoy
  traffic is no longer copied to user space (`not_decoy` and `skipped_outgoing` then stay
  near zero). If the program cannot be built (over 4,096 instructions) or attached, the
  socket stays unfiltered and the user-space checks apply as before.
* **Receive offload.** GRO/LRO coalesce segments before the taps. A coalesced frame exceeds
  the configured size, is dropped as `oversize` and raises `offload_suspected`. Disable
  offload on the capture interface (`ethtool -K <if> gro off lro off`).

Rejected alternatives:
* NFQUEUE: conntrack defragmentation (priority −400) runs before it when conntrack is loaded,
  so fragments arrive reassembled.
* XDP, AF_XDP, tc-eBPF: they need a BPF toolchain and loader, and add more `unsafe`.
* Proxying TCP or answering locally: the sensor's own stack would become a fingerprint.
* Relying on `forwarding=0` alone: the kernel still parses, defragments and tracks the packets.

## Full-size packets (1,500 bytes inner)

The outer datagram for a 1,500-byte inner packet is 1,560 bytes over IPv4 and 1,580 bytes
over IPv6 (WireGuard adds exactly 32 bytes; UDP adds 8; IP adds 20 or 40). Data packets carry
no extra framing.

1. When a tunnel comes up, the sensor probes the path inside the tunnel. It sends the
   required size with DF set, then without DF, then binary-searches the largest size that
   passes with DF set. The hub answers each probe with a reply of the probe's size, capped at
   the request (no amplification) and at `max_probe_reply`.
2. The verdict follows:
   * `unfragmented`: steady DF set.
   * `fragmented`: the outer datagrams are fragmented by the kernel. This is allowed by
     default; inner packets stay whole.
   * `insufficient`: the node is refused (`on_insufficient: refuse`) or used with smaller
     packets dropped as oversize (`degrade`).
3. Each verdict is reported as a `path_report` event with a plain-language message, for
   example: "path carries at most 1440 inner bytes unfragmented; 1500-byte inner packets
   travel as fragmented 1560-byte outer datagrams".
4. With `path.reprobe_interval_s` set, the probe runs again that long after each verdict
   while the tunnel is up. The previous verdict (eligibility and steady DF mode) stays in
   force until the new one, which is applied and reported like the first.

## Timing, queues and drop policies

* There is no batching and no timer on the packet path. A captured packet is classified,
  encrypted and handed to the kernel within the same wake-up. The single-threaded loop reads
  at most 64 frames per wake-up.
* Measured in-process, per packet, in the workspace test profile (dependencies at opt-level
  1) on an M-series Mac:
  capture to encrypted datagram 2.2 µs p50 and 2.4 µs p99; hub send to sensor injection
  2.4 µs p50 and 3.4 µs p99. Docker end to end (client → sensor → hub → sensor → client):
  0.31–0.42 ms.
* The pending queue per node is used only while that node's tunnel connects. It holds 64
  packets, drops the oldest, and drops packets older than 1 s (`stale`).
* Kernel socket buffers drop the newest (`EAGAIN` and `ENOBUFS` are counted as
  `tunnel_send` and `inject_failed`).
* Hub channels: inbound and outbound `mpsc` queues of 8,192 each, drop-newest (`try_send`);
  inbound drops are counted.
* Caps:
  * Per source (an IPv4 /32 or IPv6 /64 by default; the table is bounded, with an overflow
    bucket): `drop` or `block` for N seconds.
  * Global capture cap.
  * Global reply cap, in packets and bytes.
  * `cap_reached` is reported at most every 10 s per scope.
* Refused packets:
  * A capture whose source is a decoy, a farm address or the control prefix.
  * A reply whose source is not a decoy, or whose destination is a decoy, a farm address, the
    control prefix, unspecified, loopback, multicast or broadcast.

## Capabilities

The sensor needs `CAP_NET_RAW` (packet sockets, checked at creation only) and `CAP_NET_ADMIN`
(nftables, checked at every message). When started as root it also uses `CAP_SETUID`,
`CAP_SETGID` and `CAP_SETPCAP`, during start-up only.

After set-up the sensor:
* clears supplementary groups and sets uid and gid (real, effective, saved) to 65532;
* reduces the bounding set to `CAP_NET_ADMIN`;
* keeps `CAP_NET_ADMIN` permitted but not effective, raising it only around an nftables
  change (apply, rollback, stop);
* empties the ambient and inheritable sets and sets `no_new_privs`.

The Docker test verifies exactly this state:

| Field | Value |
|---|---|
| `Uid` | `65532` × 4 |
| `CapEff` | `0` |
| `CapPrm` | `0x1000` |
| `CapBnd` | `0x1000` |
| `NoNewPrivs` | `1` |

In a container, set the forwarding sysctls to 0 (`--sysctl net.ipv4.ip_forward=0 --sysctl
net.ipv6.conf.all.forwarding=0`), because Docker enables forwarding by default. A supervisor
that signals the sensor after the uid switch needs `CAP_KILL`.

## Tests

```sh
cd crates/rsh-edge
cargo test                                     # 57 unit, 17 transport, 5 property, 1 async hub, 4 lifecycle
cargo clippy --all-targets -- -D warnings
cargo fmt --check
# Linux lint from macOS (no cross C toolchain needed: ring's C compiles freestanding):
CC_aarch64_unknown_linux_gnu=clang \
CFLAGS_aarch64_unknown_linux_gnu="--target=aarch64-unknown-linux-gnu -DRING_CORE_NOSTDLIBINC=1 -ffreestanding" \
  cargo clippy --target aarch64-unknown-linux-gnu --all-targets [--features test-tools] -- -D warnings
# Docker integration (opt-in; never pulls; needs the pinned distroless base locally):
RSH_EDGE_DOCKER=1 cargo test --test docker -- --nocapture
#   RSH_EDGE_LINUX_BIN=<static binary> skips the cross build; RSH_EDGE_DOCKER_ARTIFACTS=<dir> keeps logs.
```

* **Transport** (`tests/transport.rs`): sensor and hub run in-process over a simulated link
  with 10 % loss, 10 % duplication and 30 % reordering, and an MTU limit. Checked:
  byte-identical delivery both ways for IPv4 (options, TCP, UDP, ICMP, GRE, SCTP and
  protocol 253, fragments, TTL 1, bad checksum, trailing bytes, truncated), IPv6 (fragments, ICMPv6) and
  1,500-byte packets; replay protection; rekey; roaming; revocation; silence towards unknown
  keys and garbage; all three path verdicts; heartbeats; the pending queue; reply and source
  rules; caps; latency.
* **Property tests** (`tests/fuzz.rs`): about 11,000 arbitrary inputs on the capture side,
  the sensor tunnel side, the hub and farm replies. Nothing panics, nothing unauthenticated
  comes out, and whatever is forwarded arrives byte for byte. The decoy-addressed
  strategy randomises every header field, including the protocol number.
* **Lifecycle** (`tests/lifecycle.rs`): a signed document is applied without reconnecting;
  refused candidates change nothing; automatic rollback; hub liveness.
* **Docker** (`tests/docker.rs`): three 64 MB containers (`rsh-edge-client`,
  `rsh-edge-sensor`, `rsh-edge-hub`) and two internal networks, all removed afterwards. The
  binary is cross-built statically on the host by `tests/docker/build.sh` (clang, rust-lld and
  `tests/docker/ar.py`, because Apple's `ar` cannot archive ELF objects) and runs on the
  pinned distroless base. The attacker segment is a macvlan network: Docker's bridges run
  br_netfilter, which drops or trims malformed IPv4 before it reaches the sensor. The test
  asserts:
  * all 18 crafted packets reach the hub byte for byte, and all 18 echoed replies reach the
    client byte for byte (TTL, ID, checksums, fragments, malformed lengths, 1,500 bytes);
  * the sensor host's kernel emits nothing related to decoy or attacker addresses (audited
    from the client, and from the sensor host's own outgoing frames);
  * the credentials listed under *Capabilities*;
  * the nftables table is present while running and gone after SIGTERM; exit code 0.
* The test binaries also pass on Linux. They were cross-built with `cargo test --no-run
  --target aarch64-unknown-linux-musl` (build.sh's environment) and run in a container: 61
  unit tests, including those of `linux::runtime`.

## Verified against a real system, and what is assumed

Verified on a Linux 7.0 kernel (Docker Desktop, arm64), as listed above:
* ARP and neighbour-discovery claiming;
* the netdev-ingress drop, the owner-flag table and its removal;
* AF_PACKET injection;
* the capability state;
* the path probe over a real UDP path (verdict `fragmented` at 1,500 MTU).

Assumed, not verified:
* Interoperability with other WireGuard implementations: boringtun speaks standard WireGuard,
  but only boringtun at both ends was exercised.
* Behaviour on kernels before 5.12 (the ownerless-table path).
* Physical NICs with offloads.
* VLAN-tagged capture interfaces.
* x86_64: build.sh supports it; it was not run.
* The control-plane fetch against a real HTTPS server. Verification and apply are tested;
  the HTTP client is not exercised by any test.
* Timer-driven rekey after 120 s: it relies on boringtun's own clock. Forced rekey is tested.
* The ARP/ND reply formats follow RFC 826, RFC 4861 and RFC 5227. They were not compared with
  captures from a particular operating system.

## Known gaps and follow-ups

* The path re-probe is periodic only (`reprobe_interval_s`); a reconnect or a roam does not
  trigger one by itself. The re-probe, the BPF filter program and its attachment compile on
  both targets but have no tests of their own yet, and the filter has not run on a real
  kernel.
* GRO/LRO is detected (`offload_suspected`), not disabled by the sensor.
* On-link claims expose the interface MAC (its OUI is a fingerprint). Set a suitable MAC on
  the interface; the sensor does not change link settings.
* boringtun keeps its own monotonic clock and uses `OsRng` internally. Session timing is
  therefore outside `rsh_base::Env`; everything the sensor itself decides uses `Env`.
* Single-threaded runtime: enough for the measured µs-scale per-packet cost, not tuned for
  multi-Gbit/s.
* The hub never sends cookie replies under load. It drops handshakes instead, because sending
  anything would make it visible.
* The control pull is a second, distinct flow from the sensor (HTTPS). Leave `control` off
  where only the tunnel may leave the network.
* The reverse path of probes (hub to sensor) is not probed separately; the hub's kernel
  fragments its replies when needed.
* Without `capture.socket_filter` the capture socket sees all traffic on the capture
  interface; non-decoy packets are classified and ignored (`not_decoy`). The filter's
  `SO_ATTACH_FILTER` call lives in `src/linux/sys.rs` under the same audit rules as the other
  socket options. VLAN-tagged frames are not matched by the filter.
* `rsh-edge run` reads `privileges.uid/gid`. Pre-shared key files changed at run time must be
  readable by that uid.
* Revocation is in memory on the hub: `Hub::unrevoke` / `HubHandle::unrevoke` lift it (the key
  can be authorised again; `reinstate` lifts it and authorises in one step), but a hub
  restarted from its configuration forgets both revocations and reinstatements; persisting
  them belongs to the control plane. Neither path has tests yet.
