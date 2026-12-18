# rsh-twin

Disposable sandboxes ("twins") that run real software, and the relay that sends qualified
attacker sessions to them (plan: docs/02 §2.6 and §8, docs/03 §3, §8 and §9, docs/07 §2).

Twins are assumed compromised at all times. This crate is a **containment boundary**: every
default denies, and every failure closes the pool rather than opening it.

| Module | Contents |
|---|---|
| `driver` | `TwinDriver` trait; `DockerDriver`, `FirecrackerDriver` (Linux only), `QemuDriver` (Unix), `MemoryDriver` (tests); `FirecrackerApi` and `QmpClient` control clients |
| `pool` | `TwinPool`: warm pool per kind, pinning, time and idle limits, destroy-and-replace, health, capacity, metrics, fail-closed freeze |
| `policy` | `QualificationPolicy`: who gets a twin. Default deny |
| `probe` | `ContainmentProbe`: the containment and recorder checks the pool depends on |
| `relay` | stream mode (bidirectional copy with tap) and exchange mode (one request, response and timing) |
| `events` | `TwinEvent` telemetry and the `TwinObserver` trait |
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
trait TwinDriver   { prepare, start, health, endpoints, pause, resume, destroy, sweep, capabilities }
trait ContainmentProbe { fn name(&self) -> &str; fn check(&self) -> BoxFuture<'_, ProbeStatus>; }
trait RelayTap     { fn on_chunk(&self, chunk: &TapChunk<'_>); }  // every chunk, both directions
trait TwinObserver { fn on_event(&self, record: &TwinEventRecord); }
trait ResponseBoundary { fn is_complete(&self, response: &[u8]) -> bool; }
```

`QualificationPolicy::evaluate(&facts, Some(&kind)) -> Qualification { decision, rule, reason }`
is pure; `TwinPool::qualify_and_acquire` evaluates, emits `QualificationDecided`, then acquires.

## Lifecycle and fail-closed behaviour

- **Starting**: the pool creates nothing and grants nothing until every `ContainmentProbe`
  has passed once. A pool without probes is refused unless `allow_without_probes: true`.
- **Probe failure, slow probe, or stale result** (older than `probe_max_age_ms`): the pool
  **freezes**. All sessions are revoked (relays stop), twins are paused for forensics and
  destroyed if pausing fails, and new sessions are refused with `PoolFrozen`.
- **Destroy failure**: after `destroy_attempts` tries the twin becomes a *zombie*, the pool
  freezes, and the destroy is retried on each maintenance pass.
- **Unfreeze** is an operator action. It re-runs the probes, destroys every paused or zombie
  twin, and fails if any probe still fails or any zombie remains.
- **Session end** (normal end, time limit, idle limit, revocation, unhealthy twin): the twin
  is destroyed, never reused. Replacement warm twins are created on the next pass.
- **Pinning**: a session asking again for the same kind gets the same twin.
- **Capacity**: `max_twins` per kind and `max_total_twins` overall. Every twin the pool
  tracks counts, including twins being created, paused, being destroyed, or zombie.

## Descriptor reference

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
        tmpfs: [{ path: /var/cache/nginx, size_mib: 16 }]
        cap_add: [CHOWN, SETUID, SETGID, NET_BIND_SERVICE]   # allow-list; everything else dropped
        user: null
        hostname: web01
        env: {}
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

Driver configuration (operator side, not per kind): `DockerDriverConfig` (`instance`,
`name_prefix: rsh-twin`, `command_timeout_ms`, `isolated_gateway_mode`, `storage_opt_size`,
`forwarder` image, bind address and base port, `helper_image` (`gateway/Dockerfile`),
`gateway: { upstream, dns_upstream, uplink_network, uplink_masquerade, relay_port,
egress_port, dns_port, max_connections, idle_timeout_secs, memory_mib }`,
`shape_bandwidth`), `FirecrackerDriverConfig` (binary, runtime directory, pre-provisioned
`tap_devices`, `jailer: { jailer_binary, chroot_base_dir, uid, gid, cgroup_version,
cgroup_root, parent_cgroup, netns, memory_overhead_mib, cpu_period_us, max_open_files }`;
per kind `scratch_drive_id` and `jail_files`), and `QemuDriverConfig` (binary, runtime
directory, `network: { mode: tap, devices: [...] }` or `{ mode: user_restricted, bind:
127.0.0.1 }`, QMP, job-poll and restore timeouts, `qemu_img_binary`, `bounded_overlays`
(true), `tc_binary`).

## How each driver contains a twin

**Docker.** For each twin the driver creates:
- a `--internal` network (with `gateway_mode_ipv4=isolated`, so the twin gets no gateway and
  no default route), using `--dns` from the descriptor;
- the twin container, run with `--read-only`, size-limited `tmpfs`, `--cap-drop ALL` plus an
  allow-list, `no-new-privileges`, and memory, swap, CPU and pids limits. It has no mounts,
  no privileges, no Docker socket and `--restart no`;
- a small per-twin **forwarder** container (nginx stream proxy). It sits on a second network
  created with masquerade and inter-container traffic disabled, and is published only on
  `127.0.0.1`. Docker does not publish ports from internal networks, so this is how the farm
  reaches the twin. The forwarder listens only on its access-network address, so the twin
  cannot connect to it.

With `gateway` configured the driver adds a default route into the fake internet (see
`src/driver/docker_gateway.rs`): an **egress agent** (`-egr`, helper image, sharing only the
twin's network namespace) sets the default route to the gateway, drops every packet leaving
for an address outside the twin subnet, and redirects all TCP to a local haproxy (original
destination from `SO_ORIGINAL_DST`, sent on in a PROXY v2 header) and all DNS to a local
dnsmasq; a **gateway** (`-gw`) on the twin network and an uplink (`-upl`, or a shared
operator network) relays those streams to rsh-fakenet's `listen.gateway` listener, adding
the twin id as the PROXY unique-id TLV, and DNS to rsh-fakenet's resolver. Its filter admits
only the twin's address and talks only to those two upstreams; it never forwards packets.
Rules are installed filter first, route last, so a failure leaves the twin without a route.
With `shape_bandwidth`, `tc` limits every interface of the twin's namespace (in the agent,
or a one-shot `-shp` helper without a gateway).

Every object is named `rsh-twin-<twin id>-{svc,fwd,net,acc,gw,egr,shp,upl}` and labelled
`rsh-twin.managed`, `rsh-twin.instance`, `rsh-twin.twin` and `rsh-twin.kind`. Destroy removes
the objects by name, then by label, and reports an error if anything is left. `sweep()`
removes everything that belongs to the instance. `owned_twins()` lists the twin labels of the
instance's objects, so that `TwinPool::sweep_orphans` (run by the first `maintain` rounds until
it completes) destroys twins of an earlier run or of an interrupted destroy; objects of the
instance whose twin label is missing or invalid are removed by `sweep_unattributed()`.

**Firecracker** (`cfg(target_os = "linux")`):
- one `firecracker --api-sock` process per twin, on a pre-provisioned tap device; with
  `jailer`, the jailer runs it chrooted at `<chroot_base_dir>/firecracker/<id>/root` as an
  unprivileged uid/gid, in a cgroup with `cpu.max` from `cpu_millis`, `memory.max` and
  `pids.max`, and with `RLIMIT_FSIZE` / `RLIMIT_NOFILE`; images are hard-linked into the jail
  (they must be readable by that uid or gid) or copied;
- an optional scratch drive (`scratch_drive_id`) is a sparse file of exactly `disk_mib`,
  the guest's only writable disk;
- `sweep()` also kills `firecracker`/`jailer` processes of an earlier run (found in `/proc`
  by `--id <twin id>` plus this driver's API socket path or jail root; signalled through a
  pidfd after re-reading the command line) and removes leftover runtime directories, jails
  and cgroups;
- the twin is created from a snapshot (`/snapshot/load` with `network_overrides`, then a
  rate-limit patch) or by a cold boot (machine config, boot source with the kernel `ip=`
  argument built from the descriptor, drive, network interface with rate limiters, then
  `InstanceStart`);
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
- `sweep()` on Linux also kills QEMU processes of an earlier run (`-name rsh-twin-<id>` and a
  QMP socket in this runtime directory) and removes their runtime directories.

Driver commands are argument vectors built from validated, typed configuration. There is no
shell, and identifiers come from `Env` randomness. Image references, paths (absolute, no
`..`), labels, hostnames, MACs and environment names are checked against allow-lists.

## Verified against a real system and not

Verified on Docker Desktop 29.10.1 (linux/arm64, linuxkit kernel 7.0.14) by
`tests/docker_integration.rs`. An `nginx:alpine` twin:
- serves HTTP 200 through both relay modes via the loopback forwarder;
- has no default route in `/proc/net/route`;
- fails to reach `1.1.1.1`, `8.8.8.8` and `host.docker.internal`;
- cannot reach the forwarder's listener;
- has `/etc/resolv.conf` pointing at the configured resolver;
- runs with these settings as reported by Docker: read-only root, not privileged,
  `CapDrop=[ALL]`, no binds, 128 MiB memory;
- pauses and resumes.

After the session, both containers and both networks are gone, checked by name and by label,
and a sweep leaves nothing for the test instance.

Not verified against a real system:
- **Firecracker:** the API request shapes and sequence come from the Firecracker API
  documentation, not a live VMM. They are tested only against a mock Unix-socket server.
  The Linux driver compiles and passes clippy for `aarch64-unknown-linux-gnu` but has never
  run.
- **QEMU:** the QMP protocol handling (greeting, capabilities, id matching, events,
  `snapshot-load` and `snapshot-save` jobs, `query-migrate`, HMP) and the QEMU command line
  are tested only against a mock QMP endpoint and a fake launcher. They have not been run on
  a real QEMU; check the flag spellings against the deployed QEMU version.
- **DNS through Docker's embedded resolver (127.0.0.11) to `--dns` servers on an internal
  network:** the test shows the configuration is applied, but no resolver answered, because
  the test uses a documentation address.
- **Masquerade-off and `gateway_mode_ipv4=isolated` on native Linux Docker:** checked only on
  Docker Desktop. Isolated gateway mode needs Docker 28 or later; set
  `isolated_gateway_mode: false` for older engines, which brings back an on-link gateway
  address but still no route out.

## Known gaps

- **The forwarder can reach the internet on Docker Desktop**, even with masquerading
  disabled on its network. The forwarder is our container, not attacker-controlled, and the
  twin cannot reach its listener. Production should use host firewalling, or a driver where
  the farm joins the twin network directly.
- **Nothing added this round has run** (no Docker, no VMM, no tests written): the Docker
  gateway, egress agent and shaper, the helper image, the jailer path, the leftover sweep,
  bounded QEMU overlays and tap shaping, pool quotas and parallel replenishment compile on
  macOS and `aarch64-unknown-linux-gnu` only. The haproxy, dnsmasq, iptables and tc command
  lines follow their documentation, not a run.
- **Docker gateway:** the uplink network may reach the internet on Docker Desktop (as the
  forwarder can); the gateway only talks to its two upstreams, but host firewalling is still
  advised. UDP other than DNS is dropped in the twin namespace; IPv6 egress is dropped when
  `ip6tables` works and the twin network has no IPv6 anyway. A twin can connect to the
  gateway relay port directly with its own PROXY header (still lands in rsh-fakenet,
  attributed by twin id). The rules stay in the namespace if the agent dies, but its death
  only shows in health checks. `tc` needs `sch_tbf`, `cls_u32` and `act_police`.
- **Firecracker:** without the jailer there is still no CPU quota or pids limit; a snapshot
  with a scratch drive needs the jailer (the drive path is recorded in the snapshot); jail
  images are linked, not chowned, so their permissions must allow the jail uid or gid.
- **QEMU:**
  - `RLIMIT_FSIZE` needs Linux; elsewhere only the health check bounds the overlay;
  - `internal_snapshot` slots are bounded by the image size, not `disk_mib`;
  - user-mode networking has no bandwidth limit (development only);
  - `-incoming file:` needs QEMU 8.2 or later.
- **Pool:** quotas are off until configured; with `require_identity` the old `acquire` and
  `qualify_and_acquire` (no requester) are refused once a quota is set, so the farm must
  switch to the `_for` variants.
- **Resize** (`TwinPool::resize`) changes a kind's warm target and cap on the running pool and
  drains surplus *unreserved warm* twins only (oldest first); twins being prepared finish and
  are drained by the next maintenance round, leased and reserved ones are never touched, so a
  lower cap is reached as sessions end. The sizes are not persisted: a restarted pool starts
  from `KindConfig`. Untested.
- **Orphan sweep** assumes one pool per driver instance (another pool's twins would look like
  orphans). It runs automatically only until one round completes; later leftovers (for
  example a crashed destroy outside the pool) wait for an explicit `sweep_orphans` call. Only
  the Docker driver lists its twins; the VM drivers rely on their full `sweep()`. An orphan
  that cannot be destroyed freezes the pool. Untested against Docker.
- **Non-DNS UDP from Docker twins is still dropped.** rsh-fakenet's gateway listener carries
  TCP streams with a PROXY header only (it refuses a header naming UDP), and the helper image
  has no UDP relay that keeps the original destination (haproxy relays TCP only). A follow-up
  needs both: a datagram framing on the gateway listener and a relay in the egress agent (or a
  FOU/IPIP encapsulation the gateway forwards to a dedicated fakenet listener).
- **Health checks** open TCP connections to the twin's services, which are visible inside
  the twin. `health_hold_ms` controls how long they stay open.
- Docker storage limits (`storage_opt_size`) are off by default because Docker Desktop's
  overlay2 does not support them. Disk is bounded by the read-only root and tmpfs sizes.
