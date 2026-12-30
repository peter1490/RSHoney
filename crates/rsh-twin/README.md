# rsh-twin

Disposable sandboxes ("twins") that run real software, and the relay that sends qualified
attacker sessions to them (plan: docs/02 §2.6 and §8, docs/03 §3, §8 and §9, docs/07 §2).

Twins are assumed compromised at all times. This crate is a **containment boundary**: every
default denies, and every failure closes the pool rather than opening it.

| Module | Contents |
|---|---|
| `driver` | `TwinDriver` trait; `DockerDriver`, `FirecrackerDriver` (Linux only), `QemuDriver` (Unix), `MemoryDriver` (tests); `AgentDriver`, the client of the twin agent (Unix); `FirecrackerApi` and `QmpClient` control clients |
| `agent` | the twin agent: a driver behind a Unix socket, run as root for a farm with no privilege (program `rsh-twin-agent`) |
| `pool` | `TwinPool`: warm pool per kind, pinning, time and idle limits, destroy-and-replace, health, capacity, metrics, fail-closed freeze |
| `policy` | `QualificationPolicy`: who gets a twin. Default deny |
| `probe` | `ContainmentProbe`: the containment and recorder checks the pool depends on |
| `relay` | stream mode (bidirectional copy with tap) and exchange mode (one request, response and timing) |
| `events` | `TwinEvent` telemetry and the `TwinObserver` trait |
| `udp_relay` | the Docker egress agent's relay of non-DNS UDP (program `rsh-udp-relay`) |
| `spec`, `id` | descriptors (`TwinSpec`, `ResourceLimits`, `NetworkAttachment`), identifiers and validators |

## Public API sketch

```rust
// Pool
let pool = TwinPool::new(config: PoolConfig, driver: Arc<dyn TwinDriver>, env: Arc<dyn Env>,
                         observer: Arc<dyn TwinObserver>, probes: Vec<Arc<dyn ContainmentProbe>>)?;
pool.maintain().await -> MaintenanceReport;           // probes, limits, health, recycle, replenish
pool.run(interval, shutdown: CancellationToken).await; // maintain() in a loop
pool.qualify_and_acquire(&policy, &facts, &kind).await -> Result<TwinLease, TwinError>;
pool.acquire(&kind, session_id).await -> Result<TwinLease, TwinError>; // pinned, warm or on demand
pool.qualify_and_acquire_for(&policy, &facts, &kind, &requester).await; // with quotas
pool.acquire_for(&kind, session_id, &requester).await;  // Requester { actor, source }
pool.driver().network_identity(lease.twin_id()).await -> Option<TwinNetworkIdentity>;
// TwinNetworkIdentity { twin_address, gateway_address, gateway_tag, source_addresses }
pool.end_session(session_id, DestroyReason::SessionEnded).await -> usize;
pool.revoke_session(session_id).await -> usize;
pool.freeze(reason).await;  pool.unfreeze().await -> Result<(), TwinError>;
pool.shutdown().await;      pool.metrics() -> PoolMetrics;  pool.mode() -> PoolMode;

// Lease
lease.twin_id(); lease.endpoint("http") -> Option<SocketAddr>; lease.revoked() -> CancellationToken;
lease.touch();  // activity for the idle limit (the relay does this itself)

// Relay
let ctx = RelayContext::for_lease(&lease, "http", env, tap: Arc<dyn RelayTap>, observer);
relay_to_lease(attacker_io, &lease, "http", &ctx, &RelayLimits) -> Result<RelaySummary, RelayError>;
relay_stream(attacker_io, twin_io, &ctx, &RelayLimits) -> Result<RelaySummary, RelayError>;
exchange_with_lease(&lease, "http", request, &ctx, &ExchangeLimits, boundary)
    -> Result<ExchangeOutcome, RelayError>;   // response bytes, first_byte_after, total, summary
exchange(twin_io, request, &ctx, &ExchangeLimits, boundary) -> Result<ExchangeOutcome, RelayError>;

// Extension points
trait TwinDriver   { prepare, start, health, endpoints, pause, resume, destroy, sweep, watch, capabilities }
                   // watch(id) -> the reason a twin ended by itself; the default never returns
trait ContainmentProbe { fn name(&self) -> &str; fn check(&self) -> BoxFuture<'_, ProbeStatus>; }
trait RelayTap     { fn on_chunk(&self, chunk: &TapChunk<'_>); }  // every chunk, both directions
trait TwinObserver { fn on_event(&self, record: &TwinEventRecord); }
trait ResponseBoundary { fn is_complete(&self, response: &[u8]) -> bool; }

// Live sizing
pool.kind_size(&kind) -> Option<KindSize>;
pool.resize(&kind, KindSize { warm, max_twins }).await -> Result<ResizeReport, TwinError>;

// UDP relay (what the rsh-udp-relay program runs)
udp_relay::relay_udp(upstream, UdpRelayLimits, inbound: mpsc::Receiver<TwinDatagram>,
                     sink: impl ReplySink, counters: Arc<UdpRelayCounters>).await;
udp_relay::linux::run(listen: SocketAddrV4, upstream: SocketAddr, limits).await;
udp_relay::{encode_frame, parse_frame, MAGIC};       // same framing as rsh-fakenet's `datagram`
```

```rust
// The twin agent (below)
let loaded = agent::AgentConfig::load(path)?;          // LoadedConfig { options, driver, kinds, slots }
let server = agent::Server::new(options, driver: Arc<dyn TwinDriver>, kinds: Vec<TwinSpec>, slots)?;
server.sweep_leftovers().await?;                       // what an earlier run left
server.serve(server.bind()?, shutdown: CancellationToken).await?;  // Err: a twin is left

// Its client, a `TwinDriver`
let driver = driver::agent::AgentDriver::new(AgentDriverConfig::new("/run/rsh-twin-agent/agent.sock"))?;
driver.describe().await -> Result<agent::protocol::Description, TwinError>;
```

`QualificationPolicy::evaluate(&facts, Some(&kind)) -> Qualification { decision, rule, reason }`
is pure; `TwinPool::qualify_and_acquire` evaluates, emits `QualificationDecided`, then acquires.

## Lifecycle and fail-closed behaviour

- **Starting**: the pool creates nothing and grants nothing until every `ContainmentProbe`
  has passed once. A pool without probes is refused unless `allow_without_probes: true`.
- **Probe failure, slow probe, or stale result** (older than `probe_max_age_ms`): the pool
  **freezes**. All sessions are revoked (relays stop), twins are paused for forensics and
  destroyed if pausing fails, and new sessions are refused with `PoolFrozen`.
- **Policing does not wait.** While a maintenance round creates or destroys twins, the same
  call goes on running the probes (every second, or a quarter of `probe_max_age_ms`) and the
  session time and idle limits.
- **A maintenance loop that stops** (hung, or no longer called) is noticed by a watchdog:
  when a lease exists and nothing has watched for `probe_max_age_ms`, the pool freezes.
- **Destroy failure**: after `destroy_attempts` tries the twin becomes a *zombie*, the pool
  pauses it, freezes, and retries the destroy on each maintenance pass.
- **Freeze** halts everything at once: twins being created are cancelled between driver
  calls and are not started, all others (zombies included) are paused concurrently. An
  unfreeze that overlaps a new freeze does not take effect.
- **Cancellation**: a caller that is dropped (a timed-out request, a cancelled
  maintenance round) never leaves a twin half-done: creations and destroys run in their own
  tasks, and a twin reserved for a caller that left is released. `shutdown` waits (bounded)
  for creations and destroys in flight.
- **VM drivers**: a VM stays on record, its tap device and disk slot reserved, until its
  process is confirmed gone and its files are removed. A failed destroy keeps failing when
  repeated; a preparation that is dropped half-way leaves a VM that `destroy` still finds.
- **Unfreeze** is an operator action. It re-runs the probes, destroys every paused or zombie
  twin, and fails if any probe still fails or any zombie remains.
- **Session end** (normal end, time limit, idle limit, revocation, unhealthy twin): the twin
  is destroyed, never reused. Replacement warm twins are created on the next pass.
- **A twin that ends by itself** (Docker driver: a container of it dies) is seen at once
  through `TwinDriver::watch`, without waiting for a health check: its lease is revoked, a
  `HealthFailure` is emitted and it is destroyed. A twin paused for forensics stays paused.
  One that ends while it is being made fails its creation at once, not after `ready_ms`.
- **Pinning**: a session asking again for the same kind gets the same twin, also while it
  is still being created: there is one creation per session and kind, and every request
  waits for it. It is abandoned when the last request waiting for it goes away.
- **Revocation** (`revoke_session`) ends every twin and lease of the session, cancels the
  creations in progress for it, and is remembered: that session id never gets a twin again
  (`TwinError::SessionRevoked`). At most 65,536 revoked sessions are remembered; past that
  the pool freezes and `unfreeze` is refused, because it could no longer keep the promise.
  The memory lasts as long as the pool: a restarted farm relies on its own kill list.
- **Capacity**: `max_twins` per kind and `max_total_twins` overall. Every twin the pool
  tracks counts, including twins being created, paused, being destroyed, or zombie.

## The twin agent

The farm reads hostile bytes and keeps no privilege; making a Firecracker twin needs root.
`rsh-twin-agent` is that root process and nothing more: one Unix socket, the drivers'
operations, and only the twins its own configuration describes. Its unit and each privilege
it has are in [`deploy/twinhost`](../../deploy/twinhost/README.md).

```text
rsh-twin-agent --config /etc/rsh/twin-agent.yaml [--check]
```

```yaml
socket: { path: /run/rsh-twin-agent/agent.sock, group: 65533, mode: "0660", allow_uids: [65533] }
driver: { kind: firecracker, config: { … with slots and jailer: the descriptor below … } }
kinds_files: [/var/lib/rsh-twin/debian/kind.yaml]   # lists as in twins.pool.kinds; their `spec` counts
abandon_after_secs: 120        # default: no request for that long destroys every twin
# limits: { max_frame_bytes: 262144, max_connections: 256, max_requests: 32,
#           request_timeout_ms: 10000, max_twins: <one per slot> }
# timeouts: { prepare_ms, start_ms, health_ms, pause_ms, destroy_ms, … }   # as the pool's
```

`--check` reads this file and the kinds files, validates them and exits; it does not look for
the binaries or `/dev/kvm`. Unknown keys are refused, and so is a socket mode that lets
others in.

**Protocol.** One connection carries one request and one reply, each a 4-byte big-endian
length and a JSON object `{"v":1,"request":…}` / `{"v":1,"reply":…}`. The requests are the
`TwinDriver` operations and `describe` (instance, driver, capabilities per kind, slot
addresses, `abandon_after_ms`); `watch` answers when the twin ends. Errors keep the
`TwinError` kind, with host paths removed (the agent's log has the whole text).
The farm and the agent beside it are of one release: a request or answer of another version, or
of another shape, is refused, and the farm then serves without twins and says that its agent
does not answer. Raise `VERSION` with every change of a request or reply once a release has one.

**Instances.** A restarted agent gives its slots out again from the first, while the farm may
still hold a lease on a twin that was in one: another session's traffic would bear the same
address. So each agent names itself with 128 random bits (`instance`), and renews the name
when it destroys its twins unasked (abandonment). A `prepare` carries the instance its caller
counts on, and another is refused: no restart can slip between `describe` and `prepare`. On a
new name the client ends every watch of a twin of the one before at once, so the pool revokes
those leases, and it makes nothing until the pool has destroyed them all.

**What the agent refuses.** A connection from a user id not in `allow_uids` (`SO_PEERCRED`);
a frame that is too large, truncated, of another version or not a request; a `prepare` of a
kind it does not have, or whose spec is not equal to its own (the error names the parts that
differ; limits may be lower, never higher), or that counts on another instance; a second twin
of a live id; more twins than `max_twins`. Ids are `TwinId`s, so
nothing a caller sends becomes a path or an argument. Connections, operations at once, watches,
the time to send a request and each operation's time are bounded: every call into the driver
takes one of the `max_requests` turns but those that free resources. A destroy waits for no
turn but that of another destroy of the same id; until the last has ended, a `prepare` of the id
is refused. A sweep waits for no turn but that of another sweep.

A twin has no maximum age in the agent, on purpose: warm twins live long. A farm that has been
taken over can keep its twins for as long as it asks something now and then; it holds no more
of them than there are slots (`max_twins`).

**What it undoes.** Operations run in tasks of their own, so a caller that leaves cancels
nothing half-way; a twin made for a caller that left is destroyed, as is one destroyed while
it was being made. It sweeps at start what an earlier run left, and does not start if that
fails. With no request for `abandon_after_secs` it destroys every twin. On SIGTERM or SIGINT
it destroys every twin, goes on answering until the callers have heard of it (10 s at most),
removes the socket and exits non-zero if a twin is left. A `sweep` that leaves anything (a
destroy that fails, or something the driver still lists) is answered with an error, never a
count.

**The client** holds the last `describe`; `name` and `capabilities` are synchronous, so
before the first one it claims only what the kind says of its image. It connects anew for each
call, so there is nothing to reconnect. What it tells the pool is what is true: a `prepare`
that never reached the agent made nothing, so the `destroy` that follows succeeds (else a
missing agent would leave a twin that cannot be destroyed, and a frozen pool); any other
`destroy` is retried for `retry_ms` and then fails, and one the agent knows nothing of has
succeeded; a `watch` outlives a break in the connection, and ends as "the twin agent was
restarted" when another instance answers. An identity that names no slot of the agent is
withheld. While it holds twins it describes the agent every third of `abandon_after`, so that a
farm that has frozen its pool, and asks nothing of its paused twins, is not taken for gone.

## Descriptor reference

The kind specs of the shipped twin images are in [`../../twins/`](../../twins/README.md)
(`wordpress/kind.yaml`); `tests/descriptors.rs` validates them.

Full examples for all three drivers are in
[`tests/fixtures/illustrative-twin-kinds.yaml`](tests/fixtures/illustrative-twin-kinds.yaml)
and a policy in
[`tests/fixtures/illustrative-qualification-policy.yaml`](tests/fixtures/illustrative-qualification-policy.yaml).
`tests/descriptors.rs` parses and validates both. Every struct rejects unknown fields.

```yaml
# PoolConfig
max_total_twins: 8
probe_max_age_ms: 30000        # default; stale probe results freeze the pool
probe_timeout_ms: 5000         # default
destroy_attempts: 3            # default
timeouts: { prepare_ms: 120000, start_ms: 60000, ready_ms: 60000, destroy_ms: 60000 }
state_file: null               # e.g. /var/lib/rsh-farm/pool-sizes.json: keeps resized sizes
kinds:
  - warm: 2                    # created ahead of demand
    max_twins: 4
    session_time_limit_ms: 1800000
    session_idle_limit_ms: 300000
    max_warm_age_ms: 86400000  # optional: recycle unused warm twins
    on_demand: false           # create when no warm twin is free (slow first response)
    spec:
      kind: web-nginx
      services: [{ name: http, port: 80 }]
      limits: { cpu_millis: 500, memory_mib: 128, disk_mib: 32, bandwidth_kbit: 2048, max_pids: 64 }
      network:                 # where the twin's DNS and default route point (rsh-fakenet)
        subnet: 10.77.0.0/24   # optional for Docker, required for VMs
        twin_address: 10.77.0.10
        gateway: 10.77.0.1     # VM drivers only, see "Known gaps"
        dns_servers: [10.77.0.1]
      backend:
        driver: docker         # docker | firecracker | qemu
        image: nginx:alpine
        read_only_root: true   # default
        tmpfs: [{ path: /var/cache/nginx, size_mib: 16 }]   # exec: true lets programs run there
                                                            # (Docker's default is noexec)
        cap_add: [CHOWN, SETUID, SETGID, NET_BIND_SERVICE]   # allow-list; everything else dropped
        user: null
        hostname: web01
        env: {}                # at most 64, each 32 KiB, 64 KiB in all (a site persona fits)
```

Policy (first matching rule wins, otherwise deny; an unconditional `grant` is rejected; an
unknown fact never matches; class names compare case-insensitively):

```yaml
rules:
  - { name: deny-research-scanners, effect: deny,  when: { source_class_in: [research-scanner] } }
  - { name: exploit-trigger,        effect: grant, when: { min_exploit_stage: trigger } }
  - { name: honey-credential,       effect: grant, when: { honey_credential_used: true } }
  - { name: watched-actor,          effect: grant, when: { actor_watchlisted: true, kinds: [windows-server] } }
```

Conditions: `min_exploit_stage` (none < detect < trigger < post_exploitation),
`honey_credential_used`, `actor_watchlisted`, `source_class_in` / `source_class_not_in`,
`exposure_class_in` / `exposure_class_not_in`, `kinds`. `QualificationPolicy::recommended()`
is the docs/02 §2.6 starting point.

Pool additions: `quotas` (`max_twins_per_actor`, `max_twins_per_source`,
`max_grants_per_actor`, `max_grants_per_source`, `window_ms`, `source_prefix_v4` (32),
`source_prefix_v6` (64), `require_identity` (true: a request without the identity a
configured quota needs is refused), `max_tracked` (a full table refuses rather than forgets))
and `replenish_parallelism` (2, at most 64 twins created at once).
A twin being created on demand counts against its requester's quota from the start, and one
whose caller gave up counts until it has been removed.

**Stored sizes** (`state_file`). `resize` saves the new size before it takes force (atomically,
mode 0600); the pool reads it at start and is not built on a file it cannot read, parse or
rewrite. A stored size holds while the kind's `warm` and `max_twins` in the configuration are
what they were at the resize; once they change, neither value is exceeded until the next
resize. When a size cannot be saved, one that only shrinks the kind still takes force and the
call reports the error; any other is refused.

Driver configuration (operator side, not per kind): `DockerDriverConfig` (`instance`,
`name_prefix: c`, `command_timeout_ms`, `isolated_gateway_mode`, `storage_opt_size`,
`allow_writable_root` (false), `owner_dir` (see "Several pools"),
`forwarder` image, bind address and base port, `helper_image` (`gateway/Dockerfile`),
`gateway: { upstream, dns_upstream, udp_upstream, uplink_network, uplink_masquerade,
relay_port, egress_port, dns_port, udp_relay_port (15002), udp_agent_port (15054),
max_connections, idle_timeout_secs, memory_mib }`,
`shape_bandwidth`), `FirecrackerDriverConfig` (below), and `QemuDriverConfig` (binary, runtime
directory, `network: { mode: tap, devices: [...] }` or `{ mode: user_restricted, bind:
127.0.0.1 }`, QMP, job-poll and restore timeouts, `qemu_img_binary`, `bounded_overlays`
(true), `tc_binary`).

### Firecracker

```yaml
# Driver (operator side).
firecracker_binary: /usr/local/bin/firecracker
runtime_dir: /run/rsh-twin        # API sockets and runtime files, one directory per twin
enable_pci: true                  # virtio over PCI: the guest looks like an ordinary cloud VM
disk_reserve_mib: 2048            # default: free space that twins' disks never eat into
api_timeout_ms: 10000             # default
health_hold_ms: 300               # default
# Exactly one of `slots` and `tap_devices`.
slots:                            # one network namespace per twin; needs the jailer
  - { netns: /run/netns/rshtw0, tap: tap0, address: 10.99.0.2, uid: 65011 }  # uid, gid: optional
# tap_devices: [rshtap0]          # pre-made taps in the driver's own network namespace
jailer:
  jailer_binary: /usr/local/bin/jailer
  chroot_base_dir: /srv/rsh-jail
  uid: 65010                      # for the slots and taps that name none
  gid: 65010
  # cgroup_version 2, cgroup_root /sys/fs/cgroup, parent_cgroup (one per driver instance;
  # default: "fc-" and a hash of chroot_base_dir), netns (not with slots),
  # memory_overhead_mib 64, cpu_period_us 100000, max_open_files 1024
---
# A kind's `backend`.
driver: firecracker
source:
  from: boot
  kernel_path: /var/lib/rsh-twin/debian/vmlinuz
  initrd_path: /var/lib/rsh-twin/debian/initrd.img   # optional
  rootfs_path: /var/lib/rsh-twin/debian/disk.img
  rootfs: private_copy          # read_only (default) | private_copy
  network_setup: guest          # kernel_argument (default: the driver appends ip=) | guest
  base_boot_args: "root=/dev/vda1 ro console=tty0 console=ttyS0,115200"
iface_id: eth0                  # default
guest_mac: null                 # default: a locally administered address made from the twin id
scratch_drive_id: null          # not with private_copy
jail_files: []                  # { host_path, jail_name, mode: read_only | private_copy }
```

`from: snapshot` takes `snapshot_path`, `mem_path` and `baked_network`, the network it was
taken with. The disks a snapshot names are `jail_files`; one that the guest writes is `mode: private_copy`.

- **Slots.** Slot `i` is a namespace with one tap that holds the gateway address and forwards the
  kind's ports to the guest address; something outside the driver makes it, as root, before the
  farm starts. The driver gives a slot to one twin at a time and takes it back only when the twin
  is confirmed gone. The twin's endpoints and its `network_identity` (`twin_address` and
  `source_addresses`) are the slot's `address`, so twins of one kind can run side by side. The
  guest's own address is the kind's `network.twin_address`, the same in every slot.
- **A user per slot.** A slot may name `uid` and `gid`; otherwise it takes the jailer's. The
  jail, the private disks, the VMM and the tap are that user's, so the tap must be made for it.
  With a `uid` of its own for each slot, a VMM that a guest has taken over can neither signal
  another VMM nor open its files. Two slots may share a uid only when neither names one.
- **Taps** share the driver's network namespace, so two twins of one kind would claim one
  address: the driver refuses the second and says to use `slots`.
- **A private copy** (`private_copy`) is made inside the jail or the runtime directory, owned by
  the jail uid. It shares blocks when the file system can (`FICLONE`: XFS, btrfs) and otherwise
  keeps the image's holes. The image is only read. The image must be no larger than
  `limits.disk_mib`: the image sets the disk's size, not the limit, so a farm does not lower
  `disk_mib` of such a kind to a pool's (`TwinSpec::disk_held_above`). Before copying, the driver checks that the file system can hold this disk,
  every disk that other twins may still fill, and `disk_reserve_mib`; a shared copy counts in
  full, because every write to it can take new space. Without reflink, allow `prepare_ms` for
  the copy of the image's data.
- **The page cache.** After a copy that read the image (no reflink), the driver writes the copy
  out and drops image and copy from the cache. A host whose memory is full of file pages has no
  huge pages left for guest memory, and guests then boot several times slower (the review of
  this driver saw up to 67 s instead of 8 to 9 s for the lab's Debian image). For the same
  reason a host with little free memory boots twins slowly, whatever filled it: size the
  farm's memory for that.
- **One driver per directories.** A driver locks `.lock` in `runtime_dir` and in
  `chroot_base_dir` for as long as it lives, and a second one is refused: it would take the
  first one's twins for leftovers. `parent_cgroup` must be one per instance too; the default
  is.
- **A root device** named in `base_boot_args` (`root=`) is not declared to Firecracker, which
  would otherwise append its own `root=/dev/vda`.

## How each driver contains a twin

**Docker.** For each twin the driver creates:
- a `--internal` network (with `gateway_mode_ipv4=isolated`, so the twin gets no gateway and
  no default route), using `--dns` from the descriptor;
- the twin container, run with `--read-only`, size-limited `tmpfs`, `--cap-drop ALL` plus an
  allow-list, `no-new-privileges`, a private cgroup namespace, and memory, swap, CPU and pids
  limits. It has no privileges, no Docker socket and `--restart no`. Its mounts are the
  descriptor's tmpfs and what Docker adds itself (`/etc/hosts`, `/etc/hostname`,
  `/etc/resolv.conf`, read-only because the root is);
- a small per-twin **forwarder** container (nginx stream proxy). It sits on a second network
  created with masquerade and inter-container traffic disabled, and is published only on
  `127.0.0.1`. Docker does not publish ports from internal networks, so this is how the farm
  reaches the twin. The forwarder listens only on its access-network address, so the twin
  cannot connect to it.

With `gateway` configured the driver adds a default route into the fake internet (see
`src/driver/docker_gateway.rs`). The twin's network namespace (address, host name, resolver)
then belongs to a **holder** container of ours that only sleeps; the **egress agent** (helper
image) and after it the twin join that namespace. The driver starts the twin only once the
agent's filter is in place, so no code of the twin runs before the rules hold, and an agent
that cannot install them fails the start with the end of its log. The agent redirects all TCP
to a local haproxy (original destination from `SO_ORIGINAL_DST`, sent on in a PROXY v2
header) and all DNS to a local dnsmasq, then sets the default route to the gateway. Its filter lets out only loopback, replies to connections
made to the twin, and the gateway's relay and DNS ports; every other packet is dropped,
also towards other addresses of the twin's own network. A **gateway** on the twin
network and an uplink (its own, or a shared operator network) relays the streams to
rsh-fakenet's `listen.gateway` listener, and DNS to rsh-fakenet's resolver. The twin can
reach the relay port itself and write its own PROXY header, so the gateway replaces the
source address with the twin's and adds its own twin id as the unique-id TLV. Its filter
admits only the twin's address and talks only to those two upstreams; it never forwards
packets. Rules are installed filter first, route last, so a failure leaves the twin without
a route. The driver's networks are created with `--ipv6=false`.
With `shape_bandwidth`, `tc` limits every interface of the twin's namespace (in the agent,
or a one-shot helper without a gateway).

**What it can put on the host's disk.** Nothing outside its limits:

- the twin's output is not stored (`--log-driver none`): `docker logs` shows nothing for a
  twin, and what an intruder writes to `/proc/1/fd/1` goes nowhere. The helper containers
  keep 1 MiB each (`local` driver, one file);
- an image that declares a `VOLUME` is refused unless the descriptor puts a tmpfs on
  exactly that path (a tmpfs above it is not enough), since Docker would otherwise make an
  anonymous volume on the host's disk, outside every limit. A tmpfs hides what the image
  holds there, so an image that needs those files cannot be used;
- `read_only_root: false` is refused unless the operator sets `allow_writable_root`: the
  three `/etc` files above then become host files the twin can grow without limit, whatever
  `storage_opt_size` does for the writable layer.

`capabilities().enforced.disk` is true only with a read-only root, and means: all the twin
can write is tmpfs (memory, within `disk_mib` for the descriptor's mounts, plus Docker's own
`/dev` and `/dev/shm`, all charged to its memory limit). It is not a quota on disk use by
the image or by Docker. A crash in a twin leaves nothing on the host: `--ulimit core=1:1` is
the limit at which the kernel neither writes a dump nor starts the program
`kernel.core_pattern` names (`apport`, `systemd-coredump`). The forwarder, gateway, egress
agent and shaper containers have the same limit.

**What a twin is told about the platform.** Container and network names, which Docker's
resolver would give out, are `name_prefix` (`c`) and a digest of instance, twin and role;
the egress filter drops everything to that resolver (`127.0.0.11`) except port 53, which is
redirected to the agent's dnsmasq (`--no-ident`). The host name is the descriptor's, or
`localhost`. No environment variable or label of the platform is inside. What remains
visible, and says "a Docker container" (not which platform): `/.dockerenv`;
`/proc/self/mountinfo` with paths under `/var/lib/docker/containers/<id>/` and
`/var/lib/containerd`; the comments Docker writes into `/etc/resolv.conf` and the nameserver
`127.0.0.11` when the descriptor names none; Docker's MAC address and subnet conventions;
the core limit of `1` byte in `/proc/self/limits` (Docker's default is no limit);
with a gateway, listening sockets on loopback (haproxy, dnsmasq, the UDP relay), a default
route, and in the UDP case a routing rule.

**Other UDP** is dropped, unless `gateway.udp_upstream` names an rsh-fakenet gateway listener
with `datagrams: true` and the helper image has the relay:

```sh
crates/rsh-twin/gateway/build.sh rsh-twin-gateway:latest    # static rsh-udp-relay in the image
```

The agent then marks the twin's datagrams, routes them to loopback and hands them to
`rsh-udp-relay` with `TPROXY`, which keeps the original destination; the relay sends them as
frames on one TCP stream to the gateway (port `udp_relay_port`, at most 4 streams), which
forwards it with the twin's identifier. Answers are sent to the twin from the address it
wrote to, and only for flows it opened (512 remembered). Datagrams to the twin's subnet,
broadcast and multicast stay dropped, port 53 goes to dnsmasq as before, and loopback is
untouched. The filter is opened after every setup step has succeeded: a missing program, a
kernel without `xt_TPROXY`, a failed step or a relay that has ended all mean dropped. The twin
can see the routing rule, the route and the relay's local port; the mark and table number are
1. The relay reads within tokio's cooperative budget, so a flood from a twin does not keep its
other tasks from running.

Every object is named `<name_prefix><16 hex digits>` (a digest of instance, twin id and
role, the same after a restart) and labelled
`rsh-twin.managed`, `rsh-twin.instance`, `rsh-twin.twin` and `rsh-twin.kind`. Destroy removes
the objects by name, then by label, and reports an error if anything is left. `sweep()`
removes everything that belongs to the instance. `owned_twins()` lists the twin labels of the
instance's objects (the VM drivers list their records, runtime directories, jails, cgroups
and leftover processes), so that `TwinPool::sweep_orphans` (run by the first `maintain` rounds until
it completes) destroys twins of an earlier run or of an interrupted destroy; objects of the
instance whose twin label is missing or invalid are removed by `sweep_unattributed()`.

**Firecracker** (`cfg(target_os = "linux")`):
- one `firecracker --api-sock` process per twin, on a slot or a tap. With `jailer` it runs
  chrooted at `<chroot_base_dir>/firecracker/<id>/root` as an unprivileged uid/gid, in the
  slot's network namespace, in a cgroup with `cpu.max` from `cpu_millis`, `memory.max`
  (`memory_mib` plus `memory_overhead_mib`), no swap and `pids.max`, and with `RLIMIT_FSIZE` /
  `RLIMIT_NOFILE`. Kernel, initrd and read-only images are hard-linked into the jail when the
  jail uid can read them and cannot write them, and copied otherwise;
- once the VMM is configured and before the guest runs, the jail is closed to its user: every
  directory in it becomes root's (0755), and every file except the private disks becomes
  root's, readable by the jail's group. A compromised VMM can then make no file. The device
  nodes and the API socket stay as the jailer made them: Firecracker opens `/dev/kvm` only
  when the guest starts;
- writable disks are the twin's own: a private copy of the image, or a sparse scratch drive of
  `disk_mib`. They go with the twin;
- the guest is told nothing about the platform: its command line is `base_boot_args` (plus
  `ip=`), its MAC is the kind's or a locally administered one, and there is no MMDS, vsock or
  logger. The serial console writes to the VMM's standard output, which is `/dev/null`;
- the network interface has a `bandwidth_kbit` rate limiter in each direction, and the vCPU
  count is `cpu_millis` rounded up to whole CPUs;
- a VMM that exits is seen at once (`watch`), and a destroyed twin's slot is reused only when
  its process, files and cgroup are gone;
- the orphan sweep and `sweep()` kill `firecracker`/`jailer` processes of an earlier run
  (found in `/proc` by `--id <twin id>` plus this driver's API socket path or jail root, also
  after the jailer's `pivot_root`; signalled through a pidfd after re-reading the command line)
  and remove leftover runtime directories, jails, disks and cgroups;
- the twin is created from a snapshot (`/snapshot/load` with `network_overrides`, then a
  rate-limit patch) or by a cold boot (machine config, boot source, drives, network interface,
  then `InstanceStart`);
- a snapshot must declare the network it was taken with, and that network must match the
  kind's network.

**QEMU/KVM:**
- the process is started paused (`-S`) with `-sandbox on` (spawn denied) and `-nodefaults`;
- QMP listens on a socket in the per-twin runtime directory;
- networking is either a tap device or `user,restrict=on` with loopback `hostfwd`;
- restore uses one of three methods: a cold boot on a throw-away overlay, an `-incoming`
  migration file, or a per-slot qcow2 restored with `snapshot-load` (falling back to HMP
  `loadvm`) and then `cont`;
- with `bounded_overlays` (default) the overlay is an explicit qcow2 (`qemu-img create -b`)
  in the runtime directory, bounded by `disk_mib` plus metadata: the health check fails a
  larger overlay and, on Linux, QEMU's `RLIMIT_FSIZE` is set to the bound before `cont`;
- with `tc_binary` each tap device is shaped to `bandwidth_kbit` per direction;
- on Linux the orphan sweep and `sweep()` kill QEMU processes of an earlier run
  (`-name rsh-twin-<id>` and a QMP socket in this runtime directory) and remove their
  runtime directories.

`health` also reads the egress agent's filter and fails a twin whose filter is not whole.

**Ends and health.** One `docker events` listener per driver reports the death of any
container of a twin (twin, holder, agent, gateway, forwarder), so the pool recycles the twin
at once. An image's own `HEALTHCHECK` only gates readiness: once it said `healthy`, a later
`unhealthy` is ignored, since an intruder can break the application at will. The published
ports and the filter are still checked.

**Several pools**, each with a driver of its own, in one process or several. With `owner_dir`
every driver of an instance holds a lock file there for as long as it lives and names itself on
each object (label `rsh-twin.owner`). The orphan sweep leaves alone the objects of another
driver whose lock is held and removes those of dead ones. The locks are the host's, like the
daemon; without `owner_dir` keep one pool per instance. One driver serves one pool: two pools on
the same driver would take each other's twins for orphans.

Driver commands are argument vectors built from validated, typed configuration. There is no
shell, and identifiers come from `Env` randomness. Image references, paths (absolute, no
`..`), labels, hostnames, MACs and environment names are checked against allow-lists.

## Verified against a real system and not

**Docker**, on Docker Engine 29.10.1, Linux x86_64 (cgroup v2 and v1, `br_netfilter` on):

- `tests/docker_integration.rs`: an `nginx:alpine` twin without a gateway serves through both
  relay modes, has no default route, cannot reach the outside or the forwarder, carries the
  hardening flags as Docker reports them, pauses, resumes and is gone after its session.
- `tests/docker_containment.rs`: two twins with a gateway and a stand-in fake internet
  (nginx reading the PROXY header, dnsmasq). From inside a twin, TCP to documentation
  addresses, to a listener on another Docker network, to the host's address on it, to
  `172.17.0.1` and to the other twin ends in the fake internet with the destination asked
  for and the twin's id (or, for the other twin, nowhere); every DNS query is answered by the
  fake resolver; other UDP, ICMP (sent with `NET_RAW`, more than a twin has) and IPv6 reach
  nothing; the gateway itself reaches only its upstreams; a forged PROXY header cannot
  change the source address or the twin id; after `docker kill` of the egress agent nothing
  gets out (looked at with the driver's watch switched off, so that the twin is still there)
  and the next maintenance round destroys the twin. With the watch, the pool destroys it at
  once. Every "nothing arrived" check has a control showing the listener does receive.
- Same file: the twin's first instruction already reaches the fake internet (the egress
  rules are installed before it starts); the death of the holder revokes the lease and removes
  every object within seconds; two drivers with `owner_dir` leave each other's twins alone and
  the survivor sweeps those of the dead one; the twin's `/etc/hosts`, `hostname` and
  `resolv.conf` stay read-only with the holder.
- Same file, on a kernel with `act_police`: bandwidth shaping (by the agent and by the
  one-shot helper) is present in the twin's namespace as `tc` reports it (the rate itself was not measured); a new pool finds
  and removes the twins and stray objects an earlier one left; `resize` grows and shrinks and
  keeps a leased twin.

- Same file, UDP relay: datagrams to documentation addresses, to a listener on another
  network, to the host and to another twin reach a stand-in datagram listener with the
  destination asked for, under the twin's address and id, and are answered from that address;
  nothing reaches the real listeners; subnet, multicast and broadcast datagrams are not
  relayed; DNS, TCP and loopback are unchanged; with the relay or the agent killed, nothing
  gets through. With an image without the relay, everything stays dropped.

- Same file, names and disk: with the gateway, the twin's log driver is `none` and the
  helpers' is bounded; a PTR query to Docker's resolver on its own port names the neighbours
  from the forwarder and gets nothing from the twin; nothing inside the twin names the
  platform; flushing the egress filter makes `health` fail. An image with a `VOLUME` is
  refused with nothing created, and with a tmpfs on it gets no volume.
- `tests/docker_wordpress.rs` (`twins/wordpress`, see its README): the shipped kind serves its
  site, reverts between sessions, contains outbound traffic, keeps its limits, and the death of
  its web server or egress agent revokes the lease at once; a twin that exits while it is made
  fails its creation at once.

The helper image's inputs are fixed in `gateway/Dockerfile` (base by digest, tools by
release; the versions it was built with are written there) and the relay is built with
`cargo build --locked`.

The shaping test needs a kernel with the traffic-control `police` action (module
`act_police`) for the ingress limit; on a host without it the egress agent ends and that test
fails (it is not skipped), while the other containment tests run. Shaping is off by default.

The containment tests need `rsh-twin-gateway:latest` (built by `gateway/build.sh`; a plain
`docker build` image also works, and then the UDP test checks that datagrams are dropped) or
`RSH_TWIN_HELPER_IMAGE`; without Docker or the images they print why and pass.

**Firecracker**, 1.19.0 with its jailer, arm64 (a Debian 13 VM with nested `/dev/kvm`, cgroup
v2), Debian 13 guests (`tests/firecracker_real.rs`, through `TwinPool`):

- two twins of one kind at once, each in its own slot, answer `SSH-2.0-` on their own
  addresses, with `network_setup: kernel_argument` and with `guest`;
- the VMM runs as its slot's uid in its slot's namespace and cgroup, with `cpu.max`,
  `memory.max`, `memory.swap.max` and `pids.max` as read back from the kernel, and with its
  standard streams on `/dev/null`; a guest that wrote 300 MiB to memory and 300 MiB to disk
  stayed within its memory limit;
- around each running twin, every directory of the jail is root's (0755), and the slot's user
  can make no file in it and can write none but its disk. It can neither signal the other
  twin's VMM nor open its disk. The images keep their owners and modes;
- after the copies (ext4), less than 16 MiB of the image is in the page cache;
- a file written in one twin is not in the other, nor in a later twin of the same slot; the
  image's SHA-256 and modification time do not change;
- from inside a guest, the other slot, the host's addresses and services of its own namespace
  are unreachable (the namespace and host firewall rules are the test's own);
- session end and shutdown leave no process, jail, runtime directory or cgroup; a second driver
  finds and removes the VMMs of one that was dropped with them running;
- the copy with holes (ext4) and the shared copy (`FICLONE`, btrfs on a loop device).

The API calls of a cold boot are the ones above. The test needs root, KVM and an image, and
prints why it skips when they are missing:

```sh
# Cross-compiled on the Mac, run as root in the KVM VM (lab/kvm/kvm.sh).
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  cargo test --no-run --target aarch64-unknown-linux-musl --test firecracker_real
sudo RSH_TWIN_FC_DIR=/var/tmp/spike ./firecracker_real-* --nocapture
```

**The twin agent**: `tests/agent.rs` runs the server over the in-memory driver and the
client and pool through it (refusals, garbage, stalled and vanished callers, abandonment,
stop, restart under a running client). See `deploy/twinhost/README.md` for the unit and what
was run against real Firecracker.

Not verified against a real system:
- **Firecracker:** x86_64 and the production hosts; snapshot restore (mock API only; pause
  and resume were run on aarch64 through the twin agent); XFS; cgroup v1; taps without slots; the farm's use of slots. The life cycle, the
  refusals and the sweep are also tested with a fake launcher and stand-in processes
  (`tests/vm_drivers.rs`, Linux).
- **QEMU:** no QEMU. QMP against a mock endpoint; life cycle, leftover sweep and the
  overlay's `RLIMIT_FSIZE` with a fake launcher and stand-in processes. The command line,
  `qemu-img` and `tc` arguments have not met the real tools: check them against the deployed
  versions.
- **Real fake internet:** the containment test uses stand-ins, not rsh-fakenet. The datagram
  framing is kept equal with rsh-fakenet's by a test vector in both crates. `relay_udp` was
  also run once by hand against rsh-fakenet's datagram listener over loopback, with a shim
  adding the PROXY header where the gateway's haproxy would (two datagrams, both recorded
  under the twin's id, the NTP one answered). That is not a test in either crate (they do
  not depend on each other) and covers neither the transparent sockets nor haproxy.
- **Other Docker hosts** (engines without isolated gateway mode, a daemon with IPv6 on by
  default). Docker 28 refuses a fixed address on a network whose subnet it picked itself, so
  the driver reads that subnet and makes the network again with it named; Docker 29 takes both.
  On Docker Desktop the containment tests that listen on the host's side of a bridge skip.

## Known gaps

- **Agent:** it runs the Firecracker driver only. An agent away for longer than `retry_ms` while the farm holds twins
  leaves them as zombies and freezes the pool until an operator re-arms it. A `resume` or
  `pause` asked of a restarted agent fails as for an unknown twin. Nothing authenticates the
  agent to the farm beyond the socket's path and permissions.
- **Without a gateway** nothing but the internal network holds the twin, and with
  `isolated_gateway_mode: false` the host's address on the twin bridge is reachable.
- **Ends** are seen through the Docker events stream: while it is being reopened after a break
  (about a second) a death waits for the reopening, and the health check remains the backstop.
  A hung process that does not exit is a health matter. The QEMU driver has no `watch`: its
  deaths show at the next health check.
- **The forwarder's network**: the forwarder is our container and the twin cannot reach its
  listener, but its access network is an ordinary bridge; host firewalling is advised (on
  Docker Desktop it reached the internet despite masquerading being off).
- **UDP relay:** IPv4 only; no relay for VM drivers; no rate limit of its own beyond the
  bandwidth shaper and rsh-fakenet's event budget. `rsh-farm` does not check that
  `udp_upstream` names a datagram listener.
- **Firecracker:** without the jailer there is no CPU quota or pids limit, and no slots; a
  snapshot with a scratch drive needs the jailer (the drive path is recorded in the snapshot);
  linked images are not chowned, so their permissions must allow the jail uid or gid.
  Disks have no I/O rate limit. Slots that name no `uid`, and all taps, share the jailer's, so
  one compromised VMM could signal the others and open their disks. A compromised VMM can
  still grow each of its own private disks up to `RLIMIT_FSIZE` (`disk_mib` + `memory_mib` +
  64 MiB), more than the free-space check set aside. The disk serial that the guest reads
  (`/sys/block/vda/serial`) is made by Firecracker from the host's device and inode numbers of
  the disk file, so a guest learns those two numbers. The free-space check counts
  this driver's own disks only: anything else on the file system can still fill it, and after a
  restart the disks of an earlier run's twins are not counted until the sweep has removed them.
  A guest can see that it is a virtual machine, and a careful one that it is Firecracker (on
  arm64: no DMI, and the `earlycon` argument it appends). No entropy device: on arm64 it did
  not shorten the boot, and no capture says that cloud VMs have one.
- **QEMU:** `RLIMIT_FSIZE` needs Linux (elsewhere only the health check bounds the overlay);
  `internal_snapshot` slots are bounded by the image size, not `disk_mib`; user-mode
  networking has no bandwidth limit (development only); `-incoming file:` needs QEMU 8.2 or
  later. Leftover processes are found through Linux `/proc` only.
- **Pool:** quotas are off until configured; with `require_identity` the plain `acquire` and
  `qualify_and_acquire` are refused once a quota is set, so the farm must use the `_for`
  variants.
- **Resize** changes a kind's warm target and cap on the running pool and drains surplus
  unreserved warm twins only, so a lower cap is reached as sessions end. The sizes are kept
  across restarts only with `state_file`.
- **Orphan sweep** tells pools of one instance apart only with `owner_dir` and a driver per
  pool (Docker driver; one host). It runs by itself until one round completes; later leftovers need an explicit
  `sweep_orphans` call. An orphan that cannot be destroyed freezes the pool.
- **Health checks** open TCP connections to the twin's services, which are visible inside
  the twin. `health_hold_ms` controls how long they stay open.
- Docker storage limits (`storage_opt_size`) are off by default because not every storage
  driver supports them. Disk is bounded by the read-only root and tmpfs sizes.
- **QEMU with `bounded_overlays: false`** (opt-out, for development) writes the guest's
  changes to an unbounded temporary file and reports `disk: false`. The VM drivers discard
  the console (`-serial null`, no Firecracker logger, null standard streams).
