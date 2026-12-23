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
| `src/config.rs`, `src/control.rs` | Serde configuration. The control plane's signed desired state: verification, mapping to a sensor configuration, pull. |
| `src/kill.rs` | The signed kill list, how old it is, and when a sensor goes dark (see *Kill switches*). |
| `src/host.rs` | The host's gateways, resolvers and control plane, which no document may turn into decoys. |
| `src/revocation.rs` | The hub's revocation list on disk. |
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
core.check_change(&candidate) / core.apply_change(candidate, version, grace);   // control plane; may withdraw every decoy
core.rolled_back() -> Option<u64>;  core.holds_back(version) -> bool;    // a revision rolled back waits
// Control documents.
let mut c = Controller::new(&ControlConfig, local: SensorConfig, own: PublicKey)?;
c.set_host_addresses(addresses);                          // never taken as decoys
c.initial(now) -> Initial;                                // Waiting | Restored | Withdrawn(.., why), each a Change
c.accept(document, running, generation, now) -> Result<Option<Change>, ControlError>;
c.applied(generation, document)?;                         // raises the floor, stores state_file
c.retry_save()?;  c.unsaved() -> bool;                    // a failed write stays due
// Kill switches.
let mut k = KillSwitches::new(&ControlConfig)?;
k.restore(now, monotonic)?;                               // the list an earlier run kept
k.accept(document, now, monotonic)?;                      // Err: the sensor cannot count it as current
k.fetch_failed(&error);                                   // changes nothing but the report
k.save_due(monotonic)?;                                   // every few seconds: a failed write, the list's age
k.withheld(&change.identity, monotonic) -> Withheld { dark, addresses };
k.status(monotonic);  k.overdue(monotonic);  k.problems(&withheld, state_unsaved, monotonic);
k.reported(monotonic) -> (generation, KillStatus);        // what the next pull says
core.withhold(withheld) -> bool;  core.capturing() -> Vec<IpNet>;  core.set_problems(..);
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
// With HubLimits::revocation_file, Hub::new fails (HubError::Revocations) on a list it cannot
// read or write.
rsh_edge::revocation::{load, store, parse, RevocationError};
```

Events (`EdgeEvent`, serde tag `event`) include: `sensor_started/stopped`, `tunnel_up/down`,
`node_change`, `path_report`, `address_claimed`, `address_conflict`, `cap_reached`,
`offload_suspected`, `config_applied/rejected/rolled_back`, `capture_withheld`,
`health_changed`, and on the hub `sensor_up/down`,
`sensor_roamed`, `sensor_revoked`, `revocations_not_saved`, `heartbeat`. A heartbeat carries
the sensor's `problems` (`dark`, `killed`, `kill_list`, `kill_list_too_large`,
`config_rolled_back`, `state_not_saved`, `kill_state_not_saved`); the field is absent when all
is well. A hub reads a problem it does not know as `unknown`. A hub from before that refuses the
whole heartbeat, and the sensor, never acknowledged, rolls back every change it is given:
**upgrade hubs before sensors.** Counters: `SensorCounters` (drops by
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
control: null   # see "Control documents" and "Kill switches"
                # { url: https://…/api/v1/nodes/desired-state, trusted_keys: { <key id>: <64 hex> },
                #   token_file: /etc/rsh-edge/node.token,
                #   state_file: /var/lib/rsh-edge/desired.json,          # required
                #   ca_file: null, interval_secs: 300, timeout_secs: 20,
                #   max_document_bytes: 16842752,   # 16 MiB + 64 KiB: 8 MiB of payload, escaped
                #   apply_grace_secs: 60, max_age_secs: 0, max_clock_skew_secs: 3600,
                #   kill_url: null,           # `url` with its last segment replaced by kill-switches
                #   kill_state_file: null,    # <state_file>.kill-switches
                #   kill_interval_secs: 15,     # 1..=30
                #   kill_max_age_secs: 86400,   # goes dark: 10..=86400, >= 2 intervals
                #   kill_warn_secs: 300,        # log warning and heartbeat `kill_list`
                #   kill_current_secs: 300 }    # a list signed within this may release; >= 2 intervals
privileges:   { uid: 65532, gid: 65532 }
max_decoys: 1024
```

`validate()` reports every violation at once: decoys overlapping farm endpoints, claims that are
not single decoy addresses, `dead_after_secs` not above twice the heartbeat interval, and so on.

## Control documents

The sensor reads the document `rsh-api` serves to a node
(`GET /api/v1/nodes/desired-state`). Nothing is pushed to the sensor.

* **Pull.** HTTPS only (rustls with ring), no redirects, no proxy, only status 200, size cap.
  The node credential is read from `token_file` at every pull and sent as
  `Authorization: Bearer`; without a readable credential nothing is sent.
* **Envelope.** `{kind, key_id, payload, signature}`, unknown fields refused. `kind` must be
  `rshoney.desired-state.v1`; `key_id` must be one of `trusted_keys`
  (`rsh-api --print-signing-key` prints id and key); the Ed25519 signature (hex,
  `verify_strict`) covers `"rshoney signed document\0" + kind + "\0" + payload`.
* **Freshness.** The generation must not go back, a pulled document must not be dated further
  ahead than `max_clock_skew_secs`, and with `max_age_secs` set not older than that. The
  document has no expiry of its own. The highest generation applied is also kept in
  `<state_file>.generation`, so deleting the state file does not let an older document back
  in. The stored document is not refused for being dated ahead: it was accepted before, and a
  clock that has fallen behind since must not stop a restarted sensor.
* **Mapping.** The sensor finds itself by its tunnel public key. Not listed, `down` or
  `retired`: it captures nothing. Its decoys are those of its group in state `deploying`,
  `active`, `burned` or `rotating` whose address is among the sensor's addresses. Excluded,
  whatever the document says: reserved ranges, farm endpoints, and the host's own addresses,
  gateways, resolvers and control plane (looked up for every document). The farm nodes are the local ones
  minus those `down` or `retired` (all kept if that would leave none). The decoy set is the
  document's, and may name addresses the local configuration does not; claims, farm
  endpoints, keys and capture settings stay local.
* **Nothing before the first document.** With `control` set, the local `decoys` say what the
  sensor may capture, not what it does: it captures nothing until a valid document arrives or
  the stored one is applied. `state_file` is required.
* **Apply.** The nftables batch first, then the core; if the core refuses, the rules are
  reverted. A change that widens the capture is on trial for `apply_grace_secs`: it is kept
  only when a heartbeat sent *after* the change is acknowledged (a tunnel that already counted
  as up proves nothing), and otherwise rolled back. Heartbeats go out every 2 s during a
  trial. A rollback restores the previous set **minus everything withdrawn since**, by a later
  document or a kill switch, and never re-captures a withdrawn address. A change that only
  narrows is never rolled back. A withdrawn address stays dropped by the kernel rule while the
  sensor runs: it goes dark, it is not handed to the sensor's own stack.
* **A revision that was rolled back waits.** With the farm away the same document would
  otherwise be applied and undone at every pull. It is tried again after a wait that starts at
  `apply_grace_secs` (at least 10 s) and doubles with each failure, up to an hour, and at
  once when the farm answers again after being silent for the grace period and for three
  heartbeat intervals (a tunnel that the rollback itself healed does not count) or when a newer
  generation arrives. Only additions
  wait: what a document withdraws stayed withdrawn through the rollback, and kill switches
  have their own path. The heartbeat reports `config_rolled_back` meanwhile.
* **Any error keeps the last good document.** Only a document that verifies changes anything;
  an error status (401, 403, 404 and 5xx alike), a redirect, a page from a proxy or an empty
  answer changes nothing. A sensor that is removed is told so by a signed document (it
  captures nothing), and the hub drops its tunnel. The applied document is kept in `state_file` and
  applied again at start before the first frame is read, so a restart without a reachable API
  does not widen back to the local configuration. A stored document that cannot be verified,
  or is too old, makes the sensor capture nothing. A state file that cannot be written is
  written again at every pull and every 5 s, and reported in the heartbeat
  (`state_not_saved`).

## Kill switches

The sensor pulls `GET /api/v1/nodes/kill-switches` on its own loop (`kill_interval_secs`,
default 15, at most 30), so that a kill arrives when the desired state cannot be published. A
pull is given up after `timeout_secs`, and after 25 s at the latest. The document is signed like the desired state, kind `rshoney.kill-switches.v1`, payload
`{generation, issued_at, engaged: [{id, scope, target?}]}`. The request carries
`rsh-kill-generation` (the list applied, 0: none) and `rsh-kill-status` (`missing`,
`applied`, `stale`, `refused`, `unreachable`, `unsaved`). While the applied list is not in the
state file, the generation is that of the list which is, and the status is never `applied`:
the control plane takes a sensor's credential away on that word.

| Switch | What the sensor does |
|---|---|
| `global`; `sensor` naming it (document id or local `sensor_id`); `sensor_group` naming its group | captures nothing |
| `decoy` | stops capturing that decoy's addresses |
| `session`, `twin_farm` | nothing: the farm's business |

### Which list releases a switch

Only a **current** list releases anything: signed within `kill_current_secs` (300 s), and of a
generation at least that of every list received before. A list that is not current, or older
than one received before, or dated more than `max_clock_skew_secs` ahead, can only add
switches. One of an older generation than the applied list does so only when it is current or
was signed after the applied one (a control plane restored from a backup); otherwise it changes
nothing, as do an unreadable, badly signed or oversized one, and no list. A switch never lifts
because the control plane is silent. The list applied is kept in `kill_state_file` and applies
again at start.

The control plane must therefore **sign the list again when it is asked for and is old**
(`rsh-api` should after 30 s). One that signs only when a switch changes leaves every sensor
with a list that ages from that moment, and they go dark a day later.

### Outage of the control plane

A control-plane outage does not take decoys down (docs/01). A sensor that cannot reach it:

| Still works | Does not |
|---|---|
| Capture, tunnels, forwarding and replies, under the last signed desired state and kill list, across restarts | Any change: new, changed or withdrawn decoys |
| Kills already applied | **A new signed kill.** Use the hub-side kill, `deploy/runbooks/kill-switches.md`: it drops the tunnel and needs nothing from the sensor |
| | Releasing a switch |

After `kill_warn_secs` (300 s) without a current list the sensor logs a warning and reports
`kill_list`. Once the newest list it heard is older than `kill_max_age_secs` (86400 s) it
withdraws everything and says why (`capture_withheld` event, log, heartbeat `dark`): a sensor
nobody has controlled for a day is not left running. It also captures nothing until the first
signed list it ever receives. It comes back by itself with the next current list. An operator
who prefers control over availability lowers `kill_max_age_secs`, but not below two minutes: the
list is signed again only every 30 s, and capture would come and go. While the control plane
answers, a kill is applied within `kill_interval_secs` (or a pull, if that took longer) plus the
next pull: at most 40 s with the defaults and 55 s with any setting.

How long a killed decoy can stay up: [For the operator](#for-the-operator).

**A sensor without a `control` section receives no signed kill at all** (an internal sensor,
whose only flow is its tunnel). For it the hub-side kill is the only one.

### A control plane restored from a backup

It holds an older generation than the sensor. A list it signs now counts as heard (the sensor
does not go dark) and any kill it names is applied, but it releases nothing, and the sensor
reports `kill_list`. Therefore:

1. **Engage again every switch that was engaged after the backup was taken.** The sensors
   still hold them; the restored control plane does not know them.
2. To get releases working again, raise the control plane's generation past what the nodes
   hold: `deploy/runbooks/control-plane-dr.md`, step 7 (a two-person approval). Do step 1
   first: the new list releases whatever it does not contain.

### The clock

A list is aged by the monotonic clock from the moment it is heard, and only a list signed
later than every one before is heard anew. Once the sensor has seen the signer sign again,
it compares lists with each other, and believes its wall clock only beyond the tolerated error:
a list older than `max_clock_skew_secs` (an hour) by it is old, so that lists somebody recorded
and plays back at their own pace release nothing and keep no sensor alive. The signer's clock
may be put right, or drift: the sensor follows within two days. What the wall clock is still
needed for:

* **TLS.** The control plane's certificate must be valid by the sensor's clock.
* **A list dated more than `max_clock_skew_secs` ahead does not count as heard.** A sensor
  further behind than that applies the kills in it, releases nothing and goes dark after a day.
  One whose clock is ahead by more than that releases nothing either; if it is ahead by more
  than a day, it goes dark within a day.
* **The first list after a start** is as old as the wall clock says. A clock that is fast by
  more than `kill_current_secs` delays releases until the list is signed again; a clock fast
  by more than `kill_max_age_secs` keeps the sensor dark until then.
* **The stored list after a restart** is as old as the wall clock says (the monotonic clock
  starts again), and at least as old as it was when the file was last written, which is every
  `kill_current_secs` of a run: a machine that starts with the same wrong time after every power
  cut does go dark, unless none of its runs lasts that long. With a clock behind its signing time by more than `max_clock_skew_secs` its
  age cannot be told, and the sensor captures nothing until its clock is right and a list signed
  later has arrived.

Time a machine spends suspended is not counted by the monotonic clock. Lists that somebody on
the path delays by less than `max_clock_skew_secs`, every one in order, cannot be told from live
ones; TLS keeps them off the path.

## For the operator

**Upgrade in this order: control plane, hubs, sensors.**

1. The control plane must serve a signed kill list from a sensor's first pull on, also when no
   switch was ever engaged, and **sign it again regularly** (meant: once it is 30 s old). A sensor
   with a `control` section captures nothing until its first list, releases nothing with one
   older than 5 minutes and goes dark a day after the last. An `rsh-api` that signs only when a
   switch changes does neither: sensors upgraded before it stop capturing.
2. Hubs (`rsh-farm`). One from before refuses the heartbeat of a sensor that has something to
   report, and that sensor then rolls back every change it is given.
3. Sensors.

**The longest a killed decoy stays up**, with the default settings, on a sensor that has not
received the kill. A kill once applied stays through all of these.

| Situation | At most |
|---|---|
| Control plane reachable | 40 s after the kill (55 s with any setting) |
| Control plane unreachable (outage) | 24 h after the last list received |
| Somebody past TLS holds the lists back | 25 h after the kill |
| ... and the sensor's clock is 1 h behind | 26 h |
| ... and the sensor's clock is X behind, X more than 1 h | 25 h + X |

Do not wait for any of these: the hub-side kill (`deploy/runbooks/kill-switches.md`) drops the
tunnel at once and needs nothing from the sensor.

**A wrong clock.** A signed kill that arrives is applied whatever the sensor's clock says.

* Sensor more than 1 h behind: releases nothing, goes dark a day after the last list it could
  count. After a restart it is dark at once, until the clock is right.
* Sensor more than about 65 min ahead: releases nothing, and goes dark early by its error less
  an hour. More than 25 h ahead: dark.
* Control plane more than 1 h ahead: sensors go dark after a day. More than about 65 min behind:
  nothing is released.
* Control plane clock put back, by up to an hour: releases can lag by up to two days.

**After a restart** the stored list applies before the first frame. Its age is what the wall
clock says, and at least what the file says, which is written every 5 minutes of running. Time
the machine was off or suspended counts only as far as its wall clock shows it. A machine whose
clock stands still and that restarts more often than every 5 minutes never ages its list: only
the hub-side kill stops that one.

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
  guard filter takes its place and the user-space checks apply; a filter for an earlier decoy
  set is never left in place. The capture socket receives nothing until it is bound, with a
  filter, to the capture interface.
* **VLAN tags.** The kernel removes one VLAN tag before packet sockets see a frame, so a
  tagged frame looks native to an unfiltered socket, and the reply would leave untagged. A
  guard filter is therefore always attached, with or without `socket_filter`: frames with a
  non-zero VLAN id are dropped (id 0, priority tagging, passes). To serve a VLAN, capture on
  its VLAN interface.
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
4. The probe runs again when a tunnel comes back up (unless `path.assume` is set), when the
   hub tells the sensor its address changed (a roam), at most every 30 s for those, every
   300 s while a node is refused as `insufficient`, and, with `path.reprobe_interval_s` set,
   that long after each verdict. The previous verdict (eligibility and steady DF mode) stays
   in force until the new one. The steady DF mode is set as soon as the verdict is known,
   before the size search ends.

## Timing, queues and drop policies

* There is no batching and no timer on the packet path. A captured packet is classified,
  encrypted and handed to the kernel within the same wake-up. The single-threaded loop reads
  at most 64 frames per wake-up.
* At each wake-up the loop takes control documents first, then the clock, the tunnel and the
  capture socket, so a flood of captured frames cannot delay a withdrawal.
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

## Revocation

`Hub::revoke` takes effect at once. With `HubLimits::revocation_file` (in the farm
configuration, `frontend.tunnel.hub.revocation_file`) the revoked keys are written to that
file, atomically, mode 0600, and read at start: a configured sensor whose key is listed is not
admitted. The hub does not start on a list it cannot read, parse or write; a missing file in an
existing directory is an empty list. A revocation that cannot be saved stays in force, is
reported (`revocations_not_saved`) and saved again every 10 s; `unrevoke` and `reinstate` are
refused while the list cannot be written. Without the setting, a restarted hub forgets.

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
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
# Filter and runtime on a real kernel, in a container with its own network namespace
# (--network none, NET_ADMIN and NET_RAW; needs Docker, a static glibc and alpine:3):
tests/netns.sh
# Docker end to end (opt-in; never pulls):
RSH_EDGE_DOCKER=1 cargo test --test docker -- --nocapture
# On a Linux host without the cross tool chain or the pinned distroless base:
RUSTFLAGS="-C target-feature=+crt-static" cargo build --features test-tools --target x86_64-unknown-linux-gnu
RSH_EDGE_DOCKER=1 RSH_EDGE_LINUX_BIN=<that rsh-edge> RSH_EDGE_DOCKER_BASE=alpine:3 \
  RSH_EDGE_DOCKER_NO_TIMING=1 cargo test --test docker -- --nocapture
#   RSH_EDGE_DOCKER_SOCKET_FILTER=1 runs the sensor with capture.socket_filter on;
#   RSH_EDGE_DOCKER_ARTIFACTS=<dir> keeps logs.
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
* **Containment** (`tests/containment.rs`): rollback after a withdrawal; confirmation only by
  a later heartbeat; the wait of a rolled-back revision; host addresses; the generation floor
  and write retries; every kill-switch scope; older, stale, replayed, forged and oversized
  lists, the largest one `rsh-api` signs; outages, answers that are no document, wrong clocks
  and restarts, lists in unusual orders, state files of every shape and the worst cases of
  the operator's table.
* **Kill list model** (`tests/kill_model.rs`): random histories of kills, releases, restarts,
  wrong clocks, restored backups and recorded lists, judged by the true time.
  `RSH_EDGE_MODEL_RUNS=1500` for a thorough run.
* **Control** (`tests/control.rs`): a fixture signed by `rsh-core`'s signer
  (`tests/fixtures/illustrative-desired-state.txt`); wrong key, kind, signature, shape,
  generation and date refused; every state of sensor, decoy and farm node; the stored document
  at start; the pull against a local TLS server (credential, status, redirect, size, plain
  HTTP).
* **Filter** (`tests/bpf.rs`): both programs run by a small interpreter against crafted
  frames and arbitrary bytes.
* **Real kernel** (`tests/netns.rs`, run by `tests/netns.sh`): the decoy and guard filters on
  packet sockets, tagged and VLAN-interface frames; and the whole runtime against a hub and a
  TLS control server in the test process: capture follows the documents, a forged one changes
  nothing, withdrawn addresses stay in the nftables table, decoy and group switches take
  addresses away and their release gives them back, refusals (403) change nothing, the table is
  gone after SIGTERM, a restart without the control server keeps the last document, and goes
  dark once the kill list is too old; under a flood on a decoy the pulls go on, a kill
  arrives, the go-dark timer fires and SIGTERM stops the sensor; a rolled-back document is
  applied when the farm returns, without another pull, and until then no pull applies it while
  a kill still finds the decoys it named; the go-dark timer fires, and the age is written, while
  the control server hangs; a pull that fails or is too large is reported; state files that
  cannot be written are reported and written once they can be.
* **Re-probe and revocation** (`tests/reprobe.rs`, `tests/revocation.rs`): reconnect, roam,
  outage during a probe, insufficient paths; restart, corrupt, unreadable and unwritable
  lists, limits.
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
## Running under systemd

The unit is the deploy package's (`deploy/ansible/roles/sensor/templates/rsh-edge.service.j2`).
What the sensor needs:

```ini
User=rsh-edge                     # any unprivileged user
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
ReadWritePaths=/var/lib/rsh-edge  # the DIRECTORY of state_file and kill_state_file: files are
                                  # replaced through a temporary file beside them
RestrictAddressFamilies=AF_PACKET AF_NETLINK AF_INET AF_INET6 AF_UNIX
SystemCallFilter=@system-service  # must keep capset
```

and what it must **not** have: `ProcSubset=pid`. It hides `/proc/net/route` and
`/proc/net/ipv6_route` (the gateways would not be kept from becoming decoys; a warning says
so) and `/proc/sys` (the check that forwarding is off would pass without having looked). No
`ReadOnlyPaths=` over the state directory; one over the key file inside it is fine.

It may keep: `NoNewPrivileges=yes`, `SecureBits=noroot-locked`, `ProtectSystem=strict`,
`ProtectHome=yes`, `ReadOnlyPaths=` on the configuration directory and the key file,
`PrivateTmp`, `PrivateDevices`, `ProtectKernelTunables`, `ProtectKernelModules`,
`ProtectKernelLogs`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`,
`ProtectProc=invisible`, `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`,
`LockPersonality`, `MemoryDenyWriteExecute`, `RemoveIPC`, `UMask=0077`,
`SystemCallArchitectures=native`,
`SystemCallFilter=~@mount @debug @reboot @swap @cpu-emulation @obsolete @raw-io @module @clock`,
`MemoryMax=` (512M is ample, also for the largest kill list) and `TasksMax=`.
Use `LimitCORE=1`, not 0: with 0 the kernel still hands a dump of this process, tunnel key
included, to a program named in `kernel.core_pattern`; 1 is the value for which it does not.

## Verified against a real system, and what is assumed

Verified on Linux 7.0 (Docker Desktop, arm64) and Linux 7.2 (x86_64), in containers:
* ARP and neighbour-discovery claiming, AF_PACKET injection, the capability state and the
  path probe over a real UDP path (Docker test; on x86_64 with an `alpine:3` base and without
  its timing report, with and without the capture filter);
* the netdev-ingress drop, the owner-flag table and its removal;
* the decoy and guard BPF filters on packet sockets, the kernel's removal of VLAN tags before
  them, and the runtime's control-document and kill-list paths (`tests/netns.sh`, x86_64).

Assumed, not verified:
* The sensor against a running `rsh-api`: the document formats are taken from its source (and,
  for the kill list, from the `rsh-core` and `rsh-farm` kill-switch work) and the desired-state
  fixture is signed by `rsh-core`'s signer, but no test runs the two together.
* Interoperability with other WireGuard implementations: only boringtun at both ends.
* Kernels before 5.12 (the ownerless-table path), physical NICs with offloads, a real 802.1Q
  trunk.
* Timer-driven rekey after 120 s: it relies on boringtun's own clock. Forced rekey is tested.
* The ARP/ND reply formats follow RFC 826, RFC 4861 and RFC 5227. They were not compared with
  captures from a particular operating system.

## Known gaps and follow-ups

* The desired state has no expiry, and `max_age_secs` is off by default: an attacker who can
  answer the pull with an old document of the current generation cannot widen it, but can
  keep the sensor from learning of a newer one. The kill list is not affected: an old one does
  not count as current.
* A wait after a rollback is not kept across a restart: the stored document is tried once
  more.
* The host's own addresses, gateways, resolvers and control plane are looked up when a new
  document arrives: an address the host takes on later is left out from the next generation.
* GRO/LRO is detected (`offload_suspected`), not disabled by the sensor.
* On-link claims expose the interface MAC (its OUI is a fingerprint). Set a suitable MAC on
  the interface; the sensor does not change link settings.
* boringtun keeps its own monotonic clock and uses `OsRng` internally. Session timing is
  therefore outside `rsh_base::Env`; everything the sensor itself decides uses `Env`.
* Single-threaded runtime: not tuned for multi-Gbit/s.
* The hub never sends cookie replies under load. It drops handshakes instead, because sending
  anything would make it visible.
* The control pull is a second, distinct flow from the sensor (HTTPS). Leave `control` off
  where only the tunnel may leave the network.
* The reverse path of probes (hub to sensor) is not probed separately; the hub's kernel
  fragments its replies when needed.
* Without `capture.socket_filter` the capture socket sees all untagged traffic on the capture
  interface; non-decoy packets are classified and ignored (`not_decoy`).
* `rsh-edge run` reads `privileges.uid/gid`. Pre-shared key files changed at run time must be
  readable by that uid (otherwise the key read at start stays in use); the node token is read at every pull, after the identity switch.
