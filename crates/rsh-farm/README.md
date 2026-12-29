# rsh-farm — the farm node

The process that *is* the decoys. It converges on the signed fleet desired state, accepts
connections for the decoys assigned to it, runs every connection through one recorded and
instrumented session pipeline (from kernel sockets or, with `frontend.kind: tunnel`, from
thin sensors that forward packets over WireGuard to a userspace TCP/IP stack), serves the protocol (today HTTP/HTTPS backed by the profile
runtime, and the shell, mail and datagram services listed in `SERVICES.md`), hands
unanswerable sessions (HTTP misses, or whole streams listed in `twins.stream`) to a twin when
policy allows, and enforces the kill
switches (the control plane's signed kill list, the desired state's and local ones) and the
fail-closed twin gate. A farm node holds only a write-only bus credential and
never accepts pushed configuration: it pulls a signed document and verifies it.

## Layout

| Module | Role |
|---|---|
| `config` | `NodeConfig`: one YAML file plus `RSH_*` overrides; `validate()` |
| `desired` | `DesiredStateManager`: file or control-plane URL (reqwest + rustls/ring, `Authorization: Bearer` node token), Ed25519 verification against pinned keys, rollback protection, last good state on disk. The only module that speaks HTTP to the control plane |
| `catalog` | Documents by name: personas, profile bundles (manifest hash, optional digest pin, signature slot), TLS personas, certificates (generated once, cached under the state dir), HTTP/2 and NTLM personas, service descriptors; personas and releases the control plane delivers come before the local files; `ReadScope` records the documents a build read |
| `catalog::delivery` | `Delivery`: fetches the signed node catalogue and what this node's decoys refer to, verifies and stores it, reports what runs (below) |
| `decoy` | `BuiltDecoy`: one immutable decoy version (routes, session token, kill state, documents read); `input_fingerprint` |
| `reconcile` | `Reconciler`: per-decoy build, atomic routing-table swap, rollback to the previous version on failure, report; `stale()` lists decoys whose inputs changed on disk |
| `frontend` | `Frontend` trait (streams; datagrams on a channel of their own; decoy resolved from the local address); `socket` (kernel sockets, `bind_map`, ephemeral ports for tests), `channel` (in-memory), `data` (data listeners), `tunnel` (below) |
| `frontend::tunnel` | `TunnelFrontend`: rsh-edge hub (WireGuard) + one rsh-netstack stack per decoy address; `config`, `sensors` (authorisation plan, address ownership, stack personas), `flows` (reflection and amplification guard), `events` (`TunnelEvent`, `TunnelMetrics`), `check` (`--check` part), `host` (stacks, streams, datagrams, data listeners) |
| `handover` | Stream hand-over to a twin for any TCP protocol listed in `twins.stream` (twin first, relay from the first byte) |
| `outbound` | What twins do on the network, as evidence: the fake internet's observer and object store (below) |
| `logging` | JSON log subscriber with per-target caps (`async_nats` at most `info`, whatever `RUST_LOG` says) |
| `budget` | Global slots (accept back-pressure), per-source budget, per-decoy cap, per-surface cap |
| `datagram` | Datagram budgets (`InFlight`: per surface, per source), `PeerGuard` (no reflection, bounded amplification, for replies and timer sends), `DatagramTelemetry` (aggregation of the node's per-datagram events) |
| `session` | `Pipeline`: ids, recorder, counters, connection-open event, service in its own task (panic isolation), max duration, recording finished, summary event with the manifest reference; datagram path (guard, aggregate sessions, unsolicited sends) |
| `events` | `BusEventSink` over rsh-bus `SpoolingPublisher` (never blocks, spools to disk, replays; `Rsh-Producer-Id`, per-producer sequence); `Emitter` stamps decoy, session, source, node and response-source annotations; `event_dropped` |
| `sequence` | `EventSequencer`: strictly increasing `event.sequence` per producer, never reused across restarts (block reservation on disk) |
| `objects` | S3-compatible recording sink (`S3SinkConfig`, rsh-store `S3ObjectStore`) behind `SpoolingObjectSink` (bounded local spool, drained later, explicit full policy) |
| `refusals` | `RefusalReporter`: rate-limited `budget_refused` events |
| `services` | `Service`/`ServiceInstance` traits, `registry`, `http/` (see `SERVICES.md`) |
| `shared` | Helpers every service family uses, built whatever features are on: `auth::HoneyAuth` (AuthPolicy from persona accounts; native CRAM-MD5, APOP and NTLM verification, `ProofVerifier` registry; substring redaction of honey passwords), `credentials` (credential events, `SecretGuard`, NTLM factories), `facts` (fact sources, placeholders, `persona_with_facts`), `descriptor`, `text` (event caps, labels), `pump` (event queues, stored objects), `tls` (TLS resolution, handshake capture, StartTLS), `overlay` (rsh-vfs overlays in the state store), `window` and `datagram` (datagram aggregation), `env`, `state` (per-actor store: memory or bus KV), `handlers` (WASM host via rsh-script), `honeytokens`, and the family modules `sqlcommon`, `dbcommon`, `mail`, `windows`; see `SERVICES.md` |
| `twin` | `TwinManager` over rsh-twin (pool, qualification, probes), `TwinGate` (fail-closed), recorder and fake-internet probes |
| `safety` | Every kill switch in force (signed list, desired state, manual, kill file, kill directory, SIGUSR1), the live sessions they end, the addresses they block |
| `kill_list` | `KillListManager`: polls the signed kill list (`KillListSource`: control-plane URL or file), verifies it, keeps it on disk, reports what is applied |
| `refusals`, `metrics` | see above; counters for every refusal, drop and guard decision |
| `metrics`, `ops` | Counters and gauges; `/metrics`, `/healthz`, `/readyz` on a separate loopback listener |
| `check` | `--check`: validates config, signature, catalogue and every decoy build without binding anything |
| `node` | `Node::start(config, NodeOptions) -> NodeHandle`; `NodeHandle::shutdown()` drains with a deadline |

## Public API

```rust
let handle: NodeHandle = Node::start(config: NodeConfig, options: NodeOptions).await?;
// NodeOptions { env, publisher, kv, object_sink, object_source, object_uploader, frontend,
//               sources, kill_source, services, twin_probes, twin_driver, manifest_signer, ops,
//               signals } — NodeOptions::new(env)
handle.poll_kills_now().await -> bool;  handle.kill_report() -> Option<KillReport>;
handle.poll_now().await -> Result<Option<ReconcileReport>, FarmError>;  // also reloads changed documents
handle.reload().await -> Option<ReconcileReport>;                       // same as SIGHUP
handle.report() / generation() / bound(&Endpoint) / readiness() / metrics_text();
handle.datagram_state() -> (GuardStats, TelemetryStats);  handle.object_spool();
handle.safety() -> &Arc<Safety>;  handle.sync_safety();  handle.twins();
// outbound (what twins do on the network); the node wires all of it itself
twins.outbound() -> &Arc<Outbound>;  twins.fakenet_addrs().await -> Option<BoundAddrs>;
outbound.session(SessionIdentity) -> SessionGuard;           // the pipeline, per session
outbound.attach(twin, decoy, session, &addrs, gateway) -> Attachment;  // per session holding a twin
outbound.bind(OutboundLimits, Binding { sink, recorder, node, metrics });
pipeline.set_outbound(Arc<Outbound>);
handle.shutdown().await -> ShutdownReport { drained, cancelled };
rsh_farm::check::check(&NodeConfig, Arc<dyn Env>).await -> CheckReport;   // .tunnel: Option<TunnelCheck>
handle.tunnel() -> Option<&Arc<TunnelFrontend>>;

// frontend::tunnel (built by Node::start when frontend.kind is tunnel)
TunnelFrontend::start(&FrontendConfig, Arc<Catalog>, Arc<dyn Env>).await -> Result<Arc<Self>, FarmError>;
tunnel.local_addr() / public_key() / events() -> Vec<TunnelEvent> / metrics() -> &TunnelMetrics / config();
tunnel.status().await -> TunnelStatus { sensors, hub, hub_inbound_dropped, flows, hosts };
tunnel.set_desired(&DesiredState).await;      // called by the node at every apply
tunnel.publish_events(Arc<dyn EventSink>, node: String, Arc<dyn Env>);  // rshoney.tunnel on the bus
tunnel.render_metrics(&mut String);           // rsh_farm_tunnel_* (part of handle.metrics_text())
tunnel::sensors::{plan(&TunnelConfig, Option<&DesiredState>) -> SensorPlan, routes(..), stack_personas(..)};
tunnel::flows::FlowTable::{new(FlowLimits), inbound(..), egress(..) -> Result<Arc<str>, EgressRefusal>, sweep(now)};
tunnel::check::check(&TunnelConfig, &Catalog, Option<&DesiredState>, served: &[IpAddr], env) -> TunnelCheck;

// handover (applied by the decoy build when twins.stream is set)
handover::wrap(inner, &Decoy, &Surface, Option<&Arc<DecoyTwin>>, Option<&Arc<TwinManager>>,
               Option<&StreamHandoverConfig>) -> Option<Arc<dyn ServiceInstance>>;
// twin (desired-state pools, egress, qualification facts)
twin::apply_pool_sizing(&mut TwinsSection, &[TwinPoolSpec]) -> Vec<String>;   // before the pool starts
twins.set_desired(&DesiredState) -> Vec<String>;  twins.pool_sizing(pool) -> Option<PoolSizing>;
twins.egress_check(&Decoy, &TwinKind) -> (Result<(), String>, Vec<String>);
twin::fetch_policy(&FetchPolicy, &grants, &sessions) -> FetchPolicy;  twin::TwinDirectory (SessionDirectory);
twins.note_actor(decoy, actor, QualifiedActor);  twins.first_byte_facts(decoy, actor, peer, session, exposure) -> SessionFacts;
twin::ActorFactsSink::new(Arc<dyn EventSink>, Arc<TwinManager>)  // EventSink: feeds note_actor
twins.remember_actors_in(Arc<dyn StateStore>);  twins.keeps_actors();
twins.recall_actor(decoy, actor).await;   // before a twin decision, bounded; never on the event path
// one twin per (decoy, actor): shared by its connections, kept `keep` after the last
twins.share_for(&DecoyTwin, actor, &SessionFacts, &Requester, keep).await -> Result<TwinShare, Refusal>;
share.lease(); share.shown(); share.failed();   // drop: give it up
twins.actor_has_twin(decoy, actor, session) -> bool;
twins.refused_pools() -> BTreeMap<pool, reasons>;
twin::{pool_conflicts(&TwinsSection, &TwinPoolSpec, &KindConfig), desired_conflicts(&TwinsSection, &[TwinPoolSpec])} -> Vec<String>;
twin::gateway_wiring(&TwinsSection, Option<&FakeNetSection>) -> Result<Vec<String>, String>;
safety.unknown_targets() -> Vec<String>;                  // kill-list sensors and groups never heard of
shared::state::HandlerStore::new(Arc<dyn StateStore>, session_ttl, actor_ttl);  // handler variables expire
NodeHoneytokens::with_platform_minter(self, &HoneytokensSection, state_dir, env) -> Result<Self, FarmError>;
logging::{subscriber(spec: Option<&str>, writer) -> impl Subscriber, init(), within_caps(&Metadata)};

pub trait Frontend { fn name(); fn set_endpoints(Vec<Endpoint>) -> Vec<EndpointStatus>; fn bound();
                     fn take_inbound() -> Option<mpsc::Receiver<Inbound>>;
                     fn take_datagrams() -> Option<mpsc::Receiver<Inbound>>; fn counters(); fn shutdown() }
pub trait Service { fn name(); fn protocols(); fn transports(); fn build(&DecoyContext) -> Arc<dyn ServiceInstance> }
pub trait ServiceInstance { fn profile(); fn warnings(); fn serve(io, SessionCtx) -> SessionEnd;
                            fn datagram(DatagramIn, SessionCtx) -> Vec<Bytes>;
                            fn wants_tick() -> bool; fn tick(now, TickCtx) -> Vec<DatagramOut>; fn shutdown(TickCtx) }
Emitter::event_dropped(&self, queue: &str);  Emitter::flush_dropped().await;
HoneyAuth::{decide, with_verifier(scheme, Arc<dyn ProofVerifier>), has_password, accept_engine_verified};
objects::{SpoolingObjectSink::open(ObjectSpoolConfig, Arc<dyn ObjectUploader>, Arc<Metrics>, Arc<dyn Env>),
          StoreUploader::new(Arc<dyn ObjectStoreExt>, expirable), s3_store(&S3SinkConfig, env, lookup)};
sequence::EventSequencer::{open(state_dir, env, metrics), next(), close()};
```

Binary: `rsh-farm --config /etc/rsh-farm/farm.yaml` (or `RSH_FARM_CONFIG`), `--check` prints a
JSON `CheckReport` and exits 0 only when usable. JSON logs on stderr (`RUST_LOG`). SIGTERM or
SIGINT drains; SIGUSR1 engages the node kill switch; SIGHUP rebuilds the decoys whose
catalogue documents changed.

A decoy version that fails to build is not built again while what it failed with stays as it
was: its desired-state entry, its persona, its releases and the catalogue documents the build
read or looked for. A new desired-state generation or SIGHUP builds it again. The running
version, if any, keeps serving.

`--check` also fetches and verifies what the control plane delivers, as the node would, and
writes and removes nothing.

`--check` also reads what the start reads and fails where the start would: a twin gateway
wired to the wrong listeners, a desired twin pool the node's kinds cannot honour, an empty,
malformed or missing recorder or honeytoken key, a corrupt manifest chain checkpoint, a state, spool or
recording directory that is a file or that the user running the check cannot write in, spool and
twin settings, the kill list's CA file, and the NATS credential and TLS files. Run it as the
service's user. It listens to nothing and connects only to the control plane. It does not see a
port that is taken, a bus or object store that cannot be reached, or a damaged honeytoken
registry. It writes the certificates it generates for the decoys to `state_dir`, as the start
would.

## Monitoring

Names are `rsh_farm_` plus the name below; no labels.

| Gauge | Meaning |
|---|---|
| `kill_list_age_seconds` | since the applied list was signed; `inf` with none |
| `kill_list_last_pull_timestamp_seconds` | a list with a good signature last received; 0: never since the start |
| `desired_state_last_pull_timestamp_seconds` | the first source (the URL, where set) last delivered a verified document; 0: never since the start |
| `kill_switches_engaged` | switches of the signed lists in force on this node |
| `kill_switch_unknown_targets` | sensors and groups those switches name that this node has never heard of |
| `kill_switches_unacknowledged` | of those, not told to the control plane: not in a list whose generation a later fetch carried there (absent with a file source). Switches added from an older or future list stay here |
| `kill_list_stops_everything` | 1: the node stops everything (no recent list, unusable stored list, too many switches) |
| `kill_list_ok`, `kill_list_generation`, `kill_list_errors` | applied and fresh; generation applied; polls that failed or were refused |
| `twin_pools_refused` | desired twin pools this node's kinds cannot honour (they give no twin) |
| `twin_pool_frozen` | 1: the twin pool is frozen and gives no twin (containment failure, a destroy that failed, a kill switch) |
| `twin_agent_answers` | only with `twins.driver` `agent`. 1: the agent answered when last asked, every `maintain_interval_ms`; 0: it is away, or refuses this farm |

| Counter | Counts |
|---|---|
| `desired_state_unreachable`, `kill_list_unreachable` | pulls that delivered nothing: no answer, timeout, any HTTP error but 401 and 403, broken or cut body |
| `desired_state_refused`, `kill_list_refused` | what arrived and was rejected (signature, format, rollback, a list dated ahead), and a node token refused or unusable |
| `twin_events`, `twin_events_summarised`, `twin_events_lost` | events of twins' traffic written; counted in a summary instead; lost because their queue was full |
| `twin_objects_stored`, `twin_objects_lost` | objects of twins' traffic kept; not kept (full queue, full recording, failed store) |

## Configuration reference

Top-level sections (all `deny_unknown_fields`): `node` (name, state_dir, assignment
`all`/`labelled` on label `rsh.farm-node`; a decoy labelled for another node is never served
or fetched here, whatever the assignment), `desired_state` (file | url + ca_file +
token_file, poll_interval_ms, timeout_ms, max_document_bytes, trusted_keys `key_id → hex`),
`catalog`
(personas, bundles `name@version → path | {path, sha256}`, bundle_keys,
require_bundle_signature, tls_personas, certificates, h2_personas, h2_by_profile,
ntlm_personas, ntlm_by_profile, descriptors, plus `*_dir` variants, `delivery` {enabled true,
max_file_bytes 16 MiB, max_release_bytes 64 MiB, max_files 2000, max_world_bytes 64 MiB,
max_store_bytes 512 MiB}),
`frontend` (kind
`socket`/`tunnel`, bind_map, ephemeral_ports, accept_queue, datagram_queue 1024,
max_datagram_bytes, `data_listeners` (see `SERVICES.md`), `tunnel` (below)),
`limits` (max_sessions, max_sessions_per_source 64, max_sessions_per_decoy 512,
max_sessions_per_surface 256 — capped at three quarters of the decoy's cap —, max_session_ms
30 min, drain_deadline_ms 10 s, over_budget `close`/`reset`, max_datagrams_in_flight,
`datagram` {max_in_flight_per_surface 128, max_in_flight_per_source 16, tick_interval_ms 100,
tick_timeout_ms 1000, max_sends_per_tick 256, peer_window_ms 120000, max_peers 16384,
max_pairs_per_peer 8, amplification_ratio 12, amplification_allowance_bytes 4096, `events`
{window_ms 60000, full_per_source 16, max_sources 1024, burst 200, per_sec 50}},
`refusal_events` {window_ms 60000, max_sources 4096, burst 20, per_sec 5}), `bus` (kind
`memory`/`nats`, nats, spooling (its `producer_id` defaults to the node name with characters
outside `[A-Za-z0-9_-]` replaced by `_`), subject_prefix, redact_secrets), `recorder` (sink
`memory`/`dir`/`s3`, config, signing_key_file, key_id), `state` (kind `memory`/`bus_kv`,
max_entries, bucket, actor_key `source_address`/`source_prefix`/`none`), `twins` (driver
`memory`/`docker`/`firecracker` (Linux with KVM, in the slots of `deploy/twinhost`; the farm
runs as root)/`agent` (the same through `rsh-twin-agent`; below), pool, kind_by_pool, `identities` (below), `actor_memory_secs` 7776000
(at least 1: how long what an actor showed counts for twin-first), node_rules, watchlist,
exchange, replay limits, maintain_interval_ms, auto_rearm, `stream` (below)), `fakenet`,
`outbound` (bounds of the record of twins' traffic, below), `safety` (kill_file, decoy_kill_dir,
check_interval_ms, `kill_list` {url (https, default: `kill-switches` beside `desired_state.url`)
| file, poll_interval_ms 5000 (100..=30000), timeout_ms 10000 (100..=20000), max_age_ms (300000
for a URL, none for a file), dark_after_ms 86400000 (1000..=86400000, in force with
max_age_ms), max_clock_skew_ms 3600000}; a URL uses `desired_state.ca_file` and `token_file`), `ops` (listen, default 127.0.0.1:9101; non-loopback refused unless
allow_non_loopback), `http` (default_conn_policy, store_bodies_from, handlers,
ntlm_verdict_mechanisms (profile extractor mechanisms that take the NTLM exchange's verdict;
empty: off; below), `handler_state` {enabled (true), max_vars 64, max_key_bytes 128,
max_value_bytes 4096, session_ttl_secs 86400, actor_ttl_secs 2592000}: WASM handler state
kept in the state store), `honeytokens` (values, key_file, derived_hex_digits; keyring_file
and kinds_file (the platform's rsh-honeytoken keyring and kind descriptors, the pipeline's
files: tokens whose kind maps to a descriptor are minted, not derived), kinds (declared kind
→ descriptor), tokens (`<pack>/<token>` → descriptor), min_tag_bits 20, max_placements
65536; placements kept in `state_dir/honeytoken-placements.json`).

**NTLM verdicts.** For a profile without `token_exchange` extractors, the farm runs the
NTLM/Negotiate exchange of `ntlm_by_profile` itself and hands the profile runtime the
request's verdict (`rsh_profile::RequestExtras`) under each mechanism of
`http.ntlm_verdict_mechanisms`, for example `[ntlm]` with an extractor
`{ id: ntlm, mechanism: ntlm, scheme: { external: {} } }`. Routes then match
`auth: { state: …, extractor: ntlm }`: `accepted` or `rejected` when the exchange completes,
`challenged` while it goes on (`${auth.challenge}` is the server's token), `failed` for a token
that does not decode (`malformed`) and for any other `Authorization` header, HTTP/2 or a
profile without an NTLM persona (`unsupported`). Without an `Authorization` header there is no
verdict. The honey accounts are never asked for such a mechanism, and only the exchange's own
credential is reported. An external extractor whose mechanism is not named extracts nothing
(warned at build).

**Desired state and twins.** `twin_pools` size the twin kinds (`kind_by_pool`, else the pool
name): at start, from the last good desired state (with none kept, from the one the source
serves then), warm twins `min(min_warm, max_twins)`, twins `min(max_twins, max_size)`,
session and idle limits and per-twin limits (`vcpus` × 1000 millicores, memory, disk,
bandwidth) the smaller of node and desired; at every apply, `max_size` caps the pool's
sessions in use (0 refuses), `max_session_seconds` ends a twin session (watchdog) and caps
relays, `idle_timeout_seconds` caps relay idle time; `min_warm` is applied live. Decoy egress
modes are mapped onto twin networks (`SERVICES.md`, stream hand-over). One limit is not always
lowered: `disk_mib` stays the kind's where a twin's disks do not take their size from it (a
private copy of an image, the drives a snapshot was taken with, a container's `tmpfs` mounts),
since a smaller limit would refuse every twin of the kind. The start logs a `twin pool sizing`
note with the two values and the reason. To give such twins a smaller disk, build a smaller
image.

A pool's `hypervisor`, `image`, `image_sha256`, `profile` and `dressed` are applied or the
pool is refused: it then gives no twin (sessions stay with the engine), the node logs an
error naming each field and counts it (`twin_pools_refused`), and `--check` reports it as an
error. A virtual-machine kind must be of the pool's `hypervisor` and declare the same `image`
and `image_sha256`; a container kind must run the pool's image name, pinned by the pool's
digest (an unpinned one is pinned when the node starts, so a changed digest needs a restart),
and stands in for a virtual machine only when told to. `profile` and `dressed` must be what
the kind declares. What a spec does not say is declared per kind in
`twins.identities.<kind>`: `{image, image_sha256, profile, dressed (false),
stands_in_for}` (`image` and `image_sha256` are for virtual-machine kinds and are not
measured). The in-memory driver (development and tests) runs no image: a kind without an
identity there is not checked.

A Docker pool with a `gateway` (a default route for twins) is refused, by `--check` and at
start, when the fake internet's `listen.gateway[]` for its upstreams has an empty
`trusted_peers` or one that trusts almost anyone, or when no `listen.dns_udp` and
`listen.dns_tcp` listener is its `dns_upstream`.

**Twin agent (`twins.driver: { kind: agent, config: … }`).** The farm keeps no privilege and
asks `rsh-twin-agent` (`rsh-twin`, unit `deploy/twinhost/rsh-twin-agent.service`) to make and
destroy the Firecracker machines, over the agent's Unix socket. `config`: `socket`, `driver`
(`firecracker`, default; `memory` in tests), `timeouts` (as `twins.pool.timeouts`: how long a
call waits for its answer, plus 5 s), `retry_ms` (10000: how long a destroy waits for an
agent that restarts), `max_frame_bytes`. `twins.pool.kinds` holds the same `kind.yaml`
entries as the agent's `kinds_files`: the agent refuses a spec that differs from its own,
except for lower limits (a desired pool lowers the kind's).
The fake-internet listeners are checked as for `kind: firecracker`, and a twin whose
identity names no slot the agent describes is refused.

A node waits 5 s at most for its first twins when it starts: a machine that boots longer
joins later, and its decoys are served meanwhile. A node that stops destroys every twin (15 s
at most; what is left is swept by the next start, or by the agent).

The farm starts without its agent, and `--check` does not need it. Until the agent answers
the pool cannot list leftovers, so it makes no twin: misses degrade and SSH sessions stay
with the emulated shell, as with any empty pool, each refusal in the events and
`twin_refused`, and the failed sweep in the log at every maintenance round. An agent that
crashes and restarts within `retry_ms` is ridden through: the new one has swept what the old
one left and knows none of its twins, which the pool then replaces. One that is away longer
while the farm holds twins makes their destroy fail, and the pool freezes as with any driver
that cannot destroy a twin: an operator re-arms it (or `twins.auto_rearm`). The agent
destroys every twin when no request comes for its `abandon_after_secs`; the farm says it is
there while it holds any.

Pool quotas (`twins.pool.quotas`) count the twins of HTTP, stream hand-over, SSH sessions and
forwarding, and RDP sessions, each under the actor key and source address of the session.
A session over a quota is served as when the pool is full, and its `rshoney.twin` `unavailable`
event says `quota`. All are off unless set: `--check` warns when the node may hold more than
one twin and neither `max_twins_per_source` nor `max_twins_per_actor` bounds how many of them
one address takes.

Environment: `RSH_NODE_NAME`, `RSH_STATE_DIR`, `RSH_DESIRED_STATE_FILE`, `RSH_DESIRED_STATE_URL`,
`RSH_DESIRED_STATE_CA_FILE`, `RSH_DESIRED_STATE_TOKEN_FILE`, `RSH_METRICS_LISTEN`,
`RSH_NATS_URL`, `RSH_NATS_USER`, `RSH_NATS_PASSWORD` (read from the environment at connect
time, never logged), `RSH_S3_ENDPOINT`, `RSH_S3_REGION` (override the S3 sink; reported as
unused when the sink is not `s3`), `RSH_S3_ACCESS_KEY_ID`, `RSH_S3_SECRET_ACCESS_KEY` (used
when the sink names no credential file; read at start, never logged).

**Recording sink `s3`.** `recorder.sink: {kind: s3, endpoint, region (us-east-1), bucket,
key_prefix, path_style (true), access_key_id_file, secret_access_key_file, ca_file,
expirable (false), request_timeout_ms (60000), spool: {dir, max_bytes (1 GiB), max_objects
(100000), body_share_percent (50), source_share_percent (10), on_full: refuse | drop_oldest,
retry_initial_ms (500), retry_max_ms (30000)}}`.
Every object is written to the local spool first (`tmp/`, then `ready/<sha256>`), so a
session never waits for the store; a drainer uploads oldest first with exponential backoff
and deletes after the store acknowledged it (the store verifies the digest). Unfinished
writes are deleted at start; finished ones left by an earlier run are uploaded. When the
spool is full, `refuse` fails the commit (the recorder reports a storage failure and the twin
gate closes) and `drop_oldest` deletes the oldest waiting object; both are counted
(`objects_spool_refused`, `objects_spool_evicted`).

**Room for captures.** What clients send (bodies, files, stored requests, the recorder's
`begin_body`) takes at most `body_share_percent` of both limits, and one client address (an
IPv6 /64) that already holds `source_share_percent` of that has its next object declined.
Declining is not a storage failure: the event or the manifest says it, and the twin gate
stays open. The same bytes waiting twice cost nothing. Under `drop_oldest` a client's object
only ever pushes out another client object, and a capture pushes those out first. The budgets
count what waits in the spool, so they bind when the store is slow or down; they do not bound
what reaches the store over time. Credentials come from the files or the
environment variables above; errors name the file or variable, never the value; `--check`
builds the client.

**Node token.** With `desired_state.url`, `token_file` is required: its content (trimmed,
visible ASCII, at most 4 KiB) is sent as `Authorization: Bearer <token>` on every pull and
re-read at each pull (rotation in place). HTTP 401/403 is reported as `node token: the
control plane refused this node's token (HTTP 401)`; `--check` reports it, or a missing or
malformed file, as an error even when a last good copy exists; the running node keeps its
current state and counts it (`desired_state_refused`). A pull that delivers nothing is counted
as `desired_state_unreachable` instead.

**Documents for this node.** The control plane names the farm node inside what it signs
(`audience`), and `node.name` must be that name. A desired state or a node catalogue that
names another node is refused. One that names no node is taken until the node has verified one
that names it, and refused from then on, also after a restart. This holds for a
`desired_state.file` used beside the URL too. A removed node is told to go `down`: it drains,
and its kill switches still reach it until it has said so.

**What a node says it applies.** Only what a restart would still know. The applied desired
state is written to `state_dir` (synced, then renamed); while that fails the node reports the
generation that is on disk, names the failure (`not_stored`) in its report and in `/readyz`,
and writes again at every poll. The kill list likewise: its generation is that of the list on
disk, and its status `unsaved` instead of `applied`. A node without `state_dir` keeps nothing:
it reports what it applied and serves nothing after a restart until it is given a document.

**A node that refuses is seen refusing.** A refused desired state goes in the next report with
a code (`wrong_node`, `unnamed`, `bad_signature`, `unreadable`, `outdated`, `too_large`), and
fleet health says what to do. A node with a control plane and no catalogue delivery reports
too (`local_content`). A refused kill list is the status `refused` of its next pull.

**Tunnel frontend (`frontend.kind: tunnel`).** Thin sensors (rsh-edge) capture the packets
sent to decoy addresses on their segment and forward them through WireGuard to the node,
which answers as the decoy from a userspace TCP/IP stack (rsh-netstack) and feeds the same
session pipeline as the socket frontend, with the attacker's true address and the original
destination address and port.

```text
 attacker ──▶ sensor (rsh-edge; owns decoy addresses 192.0.2.10, 192.0.2.11)
                │ WireGuard over UDP (sensor dials the node)
                ▼
 node: hub on frontend.tunnel.listen ─▶ dispatcher ─▶ stack 192.0.2.10 ─▶ session pipeline
                ▲                        (inbound      stack 192.0.2.11 ─▶ …
                │                         guards)      companion stacks (data listeners)
                └───── egress guard ◀───────────────── every packet a stack sends
```

`frontend.tunnel` (`deny_unknown_fields`; only `listen` and `private_key_file` required):

| Key | Default | Meaning |
|---|---|---|
| `listen` | — | UDP address the hub binds; sensors connect to it |
| `private_key_file` | — | hub WireGuard key, base64, mode 0600 or stricter; never logged (errors name the path) |
| `sensors_from` | `desired_state` | `desired_state` (`DesiredState.sensors`), `config` (`sensors` below) or `both` (desired state wins on a shared id) |
| `sensors` | `[]` | `{id, public_key, addresses: [ip…], preshared_key_file?}` |
| `sensor_groups` | `[]` (all) | only desired-state sensors of these groups |
| `preshared_key_files` | `{}` | sensor id → PSK file (0600) for desired-state sensors |
| `stack_personas` | — | `{default, by_persona: {persona → netstack descriptor}, by_address: {ip → descriptor}}`; a decoy label `rsh.net-persona` wins over both maps |
| `surface` | rsh-netstack default | port-state template of every decoy address (closed/filtered ports, filtered reply, ICMP echo); its `open` lists are ignored, the decoy's endpoints are the open ports |
| `uptime` | `{min_secs: 259200, max_secs: 3456000}` | range the uptime (TCP timestamps) of a new address is drawn from; the address's boot time is kept (`state_dir/kept/tunnel-boot/<address>`), so a stack rebuild or a node restart continues the same uptime |
| `socket_for_unowned` | `false` | bind endpoints no sensor carries on kernel sockets (else reported unbound) |
| `hub` | rsh-edge `HubLimits` | `max_sensors` 4096, `handshake_rate` 100/s, `liveness_timeout_secs` 35, `inbound_queue` 8192, `outbound_queue` 8192, `max_probe_reply` 9000 |
| `stack` | per address | `max_connections` 1024, `max_half_open` 256, `max_half_open_per_source` 32, `max_connections_per_source` 64, `max_time_wait` 512, `max_reassembly_segments` 32, `max_buffered_bytes` 16 MiB, `max_events_per_call` 256, `rate_limit_buckets` 1024, `max_transmit_per_call` 1024 |
| `bridge` | | `stream_rx_buffer` 64 KiB, `stream_tx_buffer` 64 KiB, `accept_queue` 16, `udp_queue` 256, `udp_reply_queue` 256 |
| `limits.max_addresses` | 256 | decoy addresses served through the tunnel |
| `limits.max_inner_packet` | 65535 | larger inner packets are dropped |
| `limits.per_sensor_pps` / `per_sensor_burst` | 20000 / 40000 | inbound token bucket per sensor |
| `limits.max_flows` / `max_pairs_per_flow` | 65536 / 8 | remote addresses remembered by the egress guard, decoy addresses per remote |
| `limits.flow_idle_ms` | 600000 | a remote silent this long can no longer be answered |
| `limits.amplification_ratio` / `amplification_allowance_bytes` | 12 / 4096 | bytes a spoofable reply may total per (remote, decoy address): allowance + ratio × bytes in |
| `limits.unpredictable_isn_bits` | 24 (≤ 32) | a stack persona whose initial sequence numbers carry fewer unpredictable bits (a counter, a constant, a small random increment) is *predictable*: every packet its addresses send, established segments included, counts against the amplification budget |
| `limits.stack_queue` | 1024 | packets queued to one stack (beyond: dropped and counted) |
| `limits.events_kept` | 1024 | tunnel events kept for `events()` |
| `limits.not_owned_event_interval_ms` | 10000 | at most one `address_not_owned` event per sensor in this interval |
| `limits.client_syns_kept` | 4096 | client SYNs (to open ports) kept until their connection reaches the node, which attaches it to the connection-open event; oldest forgotten first (0: none kept) |
| `limits.bus_queue` | 1024 | tunnel events queued for the bus (`rshoney.tunnel`); beyond: counted in `events_unpublished` |

Sensors are reconciled at every desired-state apply: new keys are authorised, removed,
`retired` or re-keyed sensors are revoked and their flows forgotten at once (a `down` sensor
stays authorised). An address claimed by two sensors is served through neither
(`address_conflict`). Stack personas come from `netstack` descriptors in the catalogue.
Every refusal is a counter `rsh_farm_tunnel_<name>`: inbound `packets_in`,
`packets_to_stack`, `dropped_{oversize, sensor_rate, unparsable, not_owned, conflict, martian,
no_host, flow_table_full, stack_queue}`; egress `packets_out`, `egress_{no_flow,
amplification, bad_source, unparsable, hub_refused}`, `egress_predictable_isn` (established
segments budgeted because the persona's ISNs are predictable); `streams_accepted`,
`datagrams_{received, dropped}`, `datagram_replies_dropped`, `stack_client_syns`,
`stack_anomalies`, `stack_events_dropped`, `limit_{connections, half_open, time_wait,
reassembly, buffers, backlog, other}`, `hosts_{started, stopped}`, `host_failures`,
`sensors_{authorised, refused, revoked}`, `sensor_{up, down, roamed}`, `heartbeats`,
`address_conflicts`, `data_listeners_opened`, `hub_restarts`, `events_{published,
unpublished}`, `client_syns_{kept, evicted}`; gauges `flow_sources`, `flow_pairs`, `hosts`,
`data_listeners_open`, and the hub's own counters as `rsh_farm_tunnel_hub_*`. Tunnel events
(`TunnelEvent`, tagged `event`: `sensor_authorised`, `sensor_refused`, `sensor_up`,
`sensor_down`, `sensor_roamed`, `sensor_revoked`, `heartbeat`, `address_conflict`,
`address_not_owned`, `host_started`, `host_stopped`, `hub_restarted`) are logged as JSON at
target `rsh_farm::tunnel`, kept in a ring, and published on the bus as dataset
`rshoney.tunnel` (`TunnelFrontend::publish_events`, called by the node with its event sink). `--check` adds a `tunnel` object (listen, hub public
key, sensors, addresses, errors, warnings): unreadable key or PSK files, refused sensors,
more sensors than `hub.max_sensors`, address conflicts, persona documents that do not build
(for each address family they serve), more addresses than `limits.max_addresses`, and a warning for
every stack persona with predictable initial sequence numbers (naming its addresses).
A stack persona document edited in place is read again at the next reconcile: when it
changed, the address's running stack takes it (`set_persona`: connections in progress keep
the old one); a document that no longer loads keeps the running persona, with a warning.

**Stream hand-over (`twins.stream`).** `protocols: {<surface protocol>: {service,
mode: twin_first, on_refusal: engine | close}}` and `relay` (rsh-twin `RelayLimits`:
`max_duration_ms` 600000 — capped by the decoy's `max_session` —, `idle_timeout_ms` 120000,
`max_bytes_to_twin` and `max_bytes_from_twin` 64 MiB, `chunk_size` 16384,
`connect_timeout_ms` 5000, `shutdown_timeout_ms` 2000). A clear-text TCP surface whose
protocol is listed, on a decoy with a twin grant, is relayed byte for byte from the first
byte to `lease.endpoint(service)` of a lease the twin manager grants. A protocol with no
engine in this build can be served by the relay alone (route `twin-relay`). Refused sessions
(no qualification, pool exhausted, decoy cap, gate closed, a twin kind with a default route
for a decoy whose egress is `deny_all`, unknown service) go to the engine or are closed.
See `SERVICES.md`.

**SSH sessions on a twin (`twin_shell`).** An `ssh` descriptor with this block logs in to the
decoy's twin with the login the intruder used and carries the shell, exec, pty, SFTP and SCP
channels to it; the command line of the descriptor is the fallback, and an actor given a twin
is not shown another machine unnoticed. The terminal engine stays the farm's, so client
fingerprints, credentials and commands are recorded as for any session
(`src/services/ssh/README.md`).

## Delivered personas and releases

With `desired_state.url`, `node.state_dir` and `catalog.delivery.enabled` (the default), the
node also pulls the signed node catalogue from the routes beside the desired state
(`…/catalogue`, `…/objects/{sha256}`, `…/report`), at each poll. The wire format and the
refusal rules are in `rsh-core`'s README ("Node catalogue"). The node takes only what the
decoys it serves refer to: their personas, profile releases and the generated worlds those
personas take content from (`Catalog::world`).

Which wins:

- A persona or release the catalogue names is the delivered one. A local file of the same
  name is not used, even when the delivered one cannot be taken: the decoy is not started and
  the node says why.
- A name the catalogue does not list is read from the local files (`catalog.personas`,
  `catalog.bundles`).
- The node's own policy applies to delivered releases too: `bundle_keys`,
  `require_bundle_signature` (default true: an unsigned upload is refused), `require_gate_pass`,
  and a digest pinned in `catalog.bundles`.
- Handler modules (`handlers/*.wasm`) run only from releases whose signature verified under
  `bundle_keys`. A decoy with any other release, delivered or local, is served without the
  WebAssembly host (possible only with `require_bundle_signature` off).
- TLS, HTTP/2 and NTLM personas, certificates and service descriptors stay local files.
- A release the catalogue no longer names (a withdrawn one) keeps running until the node
  restarts or the decoy changes. The control plane's health view says so.

Content is stored by hash under `state_dir/delivery`, readable by the node only, written to a
temporary file and renamed. Each object of a release is stored once its hash matches, so that
a release of more objects than the control plane answers in one round is completed over the
next ones; those of a release refused for good are removed. A release is used only once it is
whole and passes the node's policy, and one that could not fit in `max_store_bytes` is not
fetched. A version refused for what it is (signature, format, the node's policy and limits) is
not fetched again until the catalogue names another one, or the node restarts. A new version that cannot be taken (unreachable, missing, wrong hash, unsigned or wrongly signed,
over a limit, a full disk, an older or forged catalogue) changes nothing: the version held
keeps being served, across restarts too, where it is verified again. A changed persona or
release rebuilds the decoys that use it and no other.

The node tells the control plane which release each decoy runs and where it came from, what
it could not get (closed codes) and which decoys are not built as published. It sends this
when it changes, and every 10 minutes.

## Persona and descriptor inputs (rule R1)

Nothing fingerprintable is a constant in this crate. Banners, bytes, headers, delays, TLS
behaviour, HTTP/2 settings and NTLM challenges come from: the persona (fact tree, accounts,
certificates), the profile bundle (routes, flows, packs, connection policy), the TLS persona,
the certificate template, the HTTP/2 persona and the NTLM persona named in the catalogue. A
profile's fidelity gate records the TLS personas it was measured with: a surface that serves
another one, or another version of the document, gets a warning, and is refused when
`require_gate_pass` is set. An HTTP profile reads the server's own
address as `addresses.server` (nginx redirects a request without `Host` there): the persona's first
interface address or, when it lists none, the decoy's first address, shown on all of them. The test persona `tests/fixtures/illustrative-persona-gw-edge-01.yaml` is illustrative and marked
`UNVERIFIED`; the tests reference rsh-profile's, rsh-tls's and rsh-http2's illustrative
fixtures in place.

## Events

Every event of a session carries `rshoney.decoy` (id, persona, profile, exposure), `rshoney.session`,
`source`/`destination`, the actor state key (`rshoney.actor.key`; rsh-core actor ids are
assigned later by attribution); connection events add `rshoney.connection.farm_node`. Answers carry `rshoney.response.source`
(`replica`/`twin`/`synthetic`) with `basis` `exact`/`class`/`degraded`/`twin`/`synthetic`
and the route. HTTP events add JA4H, the HTTP/2 client fingerprint (Akamai format), profile
annotations (credentials removed), vuln CVEs and attack stage, miss reason, twin refusal, and
`rshoney.capture.request_body_sha256` with the raw request's facts (below). Credentials go only in `rshoney.credential` events
(`honey_account`, `result`). TLS events carry JA3/JA4 and the stored ClientHello's hash.
Honeytokens planted by a route produce `rshoney.honeytoken` (`emitted`, keyed value hash).
An HTTP response says `interim_not_sent` when interim answers were due and could not be sent
(HTTP/2, a request without a body), and `handler_state: kept` when the farm saved the state of
a handler that gave no response.
**Raw requests.** Each HTTP request is kept as one object of the recording, head and body as
received (media type `application/http`, label `http-request`), so that it can be replayed.
The event names it: `rshoney.capture.request_sha256`, `request_bytes` (how long the request
held was), `request_truncated`, and `request_form`: `exact`, or `rebuilt` for HTTP/2, which
has no such bytes on the wire (this is its HTTP/1.1 form, not the client's bytes, and it has
no trailers: a replay must not take it for the original). It is cut at
`limits.stored_request_bytes` of the connection policy (64 KiB, what the lab replays at
most), and `limits.stored_requests` (1,024) bounds how many different ones a connection keeps;
the same bytes again are not stored again. An object that is not kept is named as missing,
`request_not_kept` or `request_body_not_kept`: `limit` (the connection's or the recording's
own bound), `budget` (the spool has no room for what this client sends, see the S3 sink) or
`storage`. `request_truncated` is also true when
the request was answered on its head, whose body is then only in the recording, and for an
HTTP/2 body longer than what is held, or one with trailers (`request_trailers_dropped:
true`: the rebuilt form has none; the event lists them in `rshoney.http.request_trailers`,
each value cut at 8 KiB, credentials in them reported and cut as header fields are, and
`request_trailers_omitted` counts those not held). The body object (`request_body_sha256`)
stays as before, so those bytes are stored twice, the part of them inside the limit: a replay needs
one object for a request, and nothing can compose two. Not kept this way: pipelined bytes
discarded after a closing answer and a body drained after an early answer (both are in the
recording), and the requests a decoy pushes itself.

**Publication behind the answer.** No HTTP answer waits for the recording's sink. A request's
event, and the TLS handshake's, go to a queue of the connection: one task stores their objects
and publishes them in order, so an event leaves once the sink has taken what it names. The
queue holds `limits.publish_queue` events (16) and `limits.publish_queue_bytes` (1 MiB) of
the connection policy; past either, the next request is not handled until there is room,
which a client sees as a busy server, and nothing is dropped. The other events of a request
(credential, honeytoken, anomaly) do not wait. A session that ends empties its queue before
its summary (20 s at most). A cancelled one has 1 s: the events left then go out with
`request_not_kept` or `request_body_not_kept` set to `stopped`. A request that was being
handled or was waiting for room is recorded too (`rshoney.response.cause: cancelled`,
`answered: false`). Lost at a hard stop (the process killed, or a session task that does not
end within the node's two seconds): the queued events and their objects; the recording's
raw streams are lost with them.

**Access mark.** The recorder's manifest has no field that says who may read an artifact, so
an object that holds, or may hold, a credential has `access=credential` at the end of its
label, and its event says `rshoney.capture.request_access: credential`. That is a request
with a reported credential, an `Authorization`, `Proxy-Authorization` or `Cookie` field, a
login field or URL password of the profile, or a persona password; and every HTTP/2 body
longer than what is held, which is stored before it can be read. The SQL services mark what
they store alike: a captured statement (PostgreSQL, MySQL) or the statement of a host request
(SQL Server) that writes a password or holds one of the decoy's (the event's file or
`statement` object says `access: credential`), a bulk load that holds one, the MySQL
handshake response (it holds the client's answer), and a SQL Server login record with a
federated token (its passwords are zeroed; the token is not). Events say of that token only the
feature's identifier, length and library: it is in its `fedauth` credential event, also when the
decoy offers no federated authentication. The input an SSH command read and data no program was
given are marked, as `sudo -S` or `passwd` take a password there, unless the same bytes were
stored as a file: those are one object, and a file is not marked. **What the API has to do
with it:** serve a marked object in clear (the replay view included) only to who may read
clear passwords (`credentials.cleartext`), and audit it as a reveal; keep it out of
exports and disclosures otherwise. The mark is a lower bound (a secret nothing recognised is
not marked), so an unmarked object stays what it is today: attacker bytes, never served raw.
The session's captures hold every credential too and have no label to mark: a session with a
credential event needs the same rule. **What the API and the lab have to read:**
`request_sha256` is the request; `request_body_sha256`, which the API takes for it today, is
only the body. A truncated request is not to be offered for replay.

**A client that leaves.** A request of an HTTP/1 client that could no longer be answered is
never shown to the profile or a twin. So is one that never became whole (a head or a body cut
by the client's FIN, a timeout) or that the connection policy dealt with by itself; its
`cause` is then the connection's end, or `policy` (with `answered: true` when the policy wrote
something). When the session ends such a request yields its `rshoney.http`
event with `answered: false` and the cause, and its credential events without a decision:
those of its authorization and URL fields, and those in the fields where the profile reads a
login (`credentials` of the bundle, whatever their `when` says). HTTP/2 is alike, for a
stream the client resets (also in the middle of an upload) and for a client that leaves: the
event says `answered: false`, `cause` (`client_reset`, `client_closed`, …) and
`request_truncated: true` when the body was not all received. At most 256 such requests a
connection; how many more there were is said in an anomaly. A request the HTTP/2 engine
answers itself (a persona's `respond` reaction, such as nginx's 400 page) is recorded the
same way, from its header fields, with `answered: true`, `cause: policy` and the status
sent; it counts toward the same 256. Streams the engine resets, or ends the connection over,
for a violation or a limit are counted by kind in one `streams_refused` anomaly a session.
An HTTP/2 client that sends a request and is gone at once resets the connection, and the
decoy's next write fails: what had arrived is read and handled all the same (profile,
credentials, events), and the session closes with `io_error`. The response fields of such a
request, over HTTP/1.1 as over HTTP/2, say what the decoy decided to send, not that it
arrived. A Telnet client that leaves is
handled alike: what was recorded but not served says `answered: false`, and commands say they
were not executed. So do SQL Server batches, FTP commands, and MySQL and PostgreSQL
statements (outcome `not_run`); a login among them has no decision. IMAP and POP3 commands
are alike; a message such a client appends is kept and not stored. An RDP password sent by
a client that had left has no decision. An SMB path anomaly is reported once for a path, not once for each call on it. Every session
ends with a `rshoney.connection` `close` summary carrying byte counts, duration,
close reason (`panic`, `max_duration`, …) and `rshoney.capture.manifest_sha256`, with
`rshoney.capture.marks_reoffers: true` (this node's object store marks the bytes it is offered
again; retention of recordings deletes nothing while recent sessions lack it). Datagrams
beyond the per-source budget share an aggregate session closed by one summary
(`event.action: datagram-summary`, `rshoney.connection.aggregate` with counts of datagrams,
bytes, replies, timer sends and refused sends; overflow summaries carry no source). Node
anomalies (`rshoney.anomaly`, protocol `farm` or the engine): `budget_refused` (rate-limited
per source and window, plus a window summary) and `events_dropped` (a service queue dropped
events; a few events per session, never one per drop).

**A request with many passwords.** A statement, batch or call gets a credential event for each
of its first 256 passwords (SQL Server: distinct, with their account). Past those, its events
say how many were left (`passwords_not_reported`) and carry `access: credential`; nothing cuts
them, so they stay in the statement. The MySQL and PostgreSQL engines also count them in a
`passwords_not_reported` anomaly. `passwords_uncounted: true` says that there were more than
were even counted (a text is read for at most 256 passwords; SQL Server: a request looks up 64
variables). A connection string with more than 64 passwords is read in pieces by the farm; a
credential the engine did not report itself says `past_reader_limit: true` (PostgreSQL). See
Known gaps for what each engine still leaves out.

**Redaction.** Passwords belong in `rshoney.credential` events, where they are sealed or
redacted downstream. One rule (`shared::redact`): **only bytes that a credential event of the
same session reports are cut, and nothing else is.** The emitter notes what each credential
event reports (`Emitter::reported`), takes it back when that event is dropped, and every
function that cuts takes that record as its input. A password is cut where it stands: the rest
of the statement, header or line stays readable. What no event reports (a line cut short, a
`Basic` value that is not base64, a payload in the place of a password, anything past a limit)
stays as sent: it is evidence.

Where a reported password is cut, always where it was read:

* **SQL** (PostgreSQL, MySQL, TDS): in the statement that writes it, and in the targets, names
  and command lines taken from it (one that is the password whole is cut, unless the request
  also writes that literal as something else). A TDS call: the argument it was read from, not
  every argument with the same text. A string continued over lines or comments is one
  password. A part of a concatenation (`'a' || 'b'`, `CONCAT(…)`) is reported by nothing and
  cut nowhere. `password=@p`, with `@p` a variable of the request, names no password.
* **HTTP**: the `Authorization` and `Proxy-Authorization` credentials, the password of a
  `user:password@` URL (reported percent-decoded, as a `url_userinfo` credential), and the
  header, query parameter or cookie the profile reads a password from. The same text anywhere
  else stays: it is what the client sent as something else. So does the same base64 in
  `X-Auth`, in a cookie the profile does not name, or in any other field.
* The authentication lines of an anomaly excerpt (IMAP, POP3, FTP), held until the command
  reports; RDP excerpt bytes, as text or UTF-16LE.

The LDAP and SMTP engines hide the passwords of their own events: the farm cuts nothing there.

**Credentials under load.** A password is cut only once its credential event has a place. A
service event queue keeps 64 slots past `event_queue` for credential events alone, and the
PostgreSQL, MySQL and Redis engines wait for room, at most `credential_wait_ms` (1000 by
default, `bridge` or `capture` section of the service descriptor), before they take the next
command: a flood is slowed instead of losing evidence. A credential event that still finds no
room, or that the sink refuses, is dropped and counted, reports nothing, and its password is
cut from no other event. A sink that refuses a credential event after the queue took it is
another matter: events built meanwhile may already have the password cut, and they are not
rewritten. As soon as the sink takes an event again (or when the session ends) a
`rshoney.anomaly` event with code `credentials_refused` says how many credential events were
lost that way (`credentials`); the passwords are then only in the session's recording. A sink
that still refuses at the end of the session takes that report with it: the metric
`events_rejected` counts both.

Apart from that rule, the `Emitter` redacts every event: any honey password of the decoy's
persona accounts (enabled or not) is replaced by `[redacted]` wherever it occurs as a
substring of a string field (`shared::auth::HoneyAuth::redact_json`), and no length limit
keeps the start of one. Counters: `events_redacted`, `events_redaction_failed` (an event that
could not be re-read is dropped, not published). The persona's fact tree given to documents
and placeholders has no `accounts[].password` and no `certificates[].reference`. Possibly
holding a password an attacker typed: shell command lines, stored statements, uploaded
content, session recordings, LDAP search filters and CredSSP token excerpts (NTLM hash
material). Not covered: in a PostgreSQL query of several statements, the text of those after a
failing one is in no event (only the passwords they write are reported).

**Event budget (SMB, RDP).** A session publishes at most `limits.max_events` events. Each of
credentials, commands, files, honeytokens and outbound attempts has `limits.kept_events` of
them to itself (absent: a twentieth of `max_events`, at least one; never more than a fifth).
What is left is for any event: anomalies and protocol events live there, and so do those five
kinds once their own share is used. So each session publishes at least `kept_events` events of
each of the five kinds, however many of the others it causes. Nothing more is promised: past
its share and the common part, an event is dropped and counted, and a dropped credential
event's password is cut from no other event.

**Contract with the pipeline.** Every bus message carries `Content-Type`,
`Rsh-Schema-Version: 1`, `Rsh-Producer-Id: <producer id>` and `Nats-Msg-Id: <event id>`
(deduplication); the subject is `<subject_prefix>.<dataset suffix>`. `event.sequence` is
strictly increasing per producer id and never reused across restarts: the node reserves
blocks of 4096 numbers in `<state_dir>/event-sequence` (written atomically before use) and
writes the exact next number at a clean shutdown, so a clean restart continues without a
gap and a crash skips at most the rest of a block. Without a state directory the sequence
starts from the current time in microseconds. Two nodes must not share a producer id.

## What a twin does on the network

A twin reaches only the node's fake internet. Everything the fake internet reports about a
twin is written as an event of the node. Every object it hands over goes into a signed
recording. Nothing has to be configured.

| Recorded | Event | Held in it |
|---|---|---|
| each attempt and its answer (DNS, TCP, UDP, mail) | `rshoney.outbound` | verdict, `destination`, protocol, bytes both ways, payload hash and preview, `dns` question and answer, mail envelope, the fake internet's notes |
| HTTP request | `rshoney.outbound` (`twin-http-request`) | method, `url`, `user_agent`, up to 64 headers and 32 KiB of them; the raw head is stored |
| payload fetch, done or refused | `rshoney.outbound` (`twin-fetch`) | `url`, hops with the addresses, status, content type, SHA-256, policy |
| TLS client hello | `rshoney.tls` | JA3, JA4, server name, the stored hello |
| first bytes a client sends | `rshoney.outbound` (`twin-banner`) | text, and 256 bytes in hex |
| password or key given to a sink | `rshoney.credential` | as for any service |
| broken protocol, a limit, a failed store | `rshoney.anomaly` | code and detail |
| fetched payload, mail message, request body, raw stream | `rshoney.file` | hash, object, `artifact.origin` (`fetch` or `upload`), `source_url`, mail addresses |

**Whom it is named for.** The fake internet asks who a connection is when it accepts it, and
gets a tag: the decoy, the session and the twin's id. That tag is the only thing that names
the connection, for the record and for the fetch policy alike; the address it came from is kept
as a fact and names nobody, since another VM may have it by the time the connection ends.
`rshoney.outbound.attribution` says what came of it, and `rshoney.outbound.twin_id` names the
twin.

| `attribution` | Meaning | Annotations |
|---|---|---|
| `session` | one open session holds the tag's twin | decoy, actor, `rshoney.session.id` |
| `actor` | several open sessions of one actor on one decoy hold it | decoy, actor, `outbound.sessions`; no session id |
| `after_session` | no open session holds it | decoy, actor, `outbound.last_session_id`; no session id |
| `unattributed` | accepted without a tag | none: no twin, session, peer or recording of a session |

- When the tag's twin is gone, or its session is older than the record remembers, the tag alone
  names the connection, with the tag's twin id: `session` while that session is still open,
  `after_session` otherwise. Who holds another twin plays no part, also when that twin is the
  same actor's next one or has the same address.
- The record remembers the last 1,024 closed sessions of the node, of all services. A
  forgotten session is still named by its id and decoy, without actor or peer.
- The directory's entry of a twin goes as soon as its lease is revoked or its slot is dropped,
  whichever comes first, and only the entries of that twin go. What the VM opens after that is
  `unattributed`: nothing is guessed.
- A twin shared by an actor's connections (`share_for`) is held by those that use it: kept
  without one, its traffic is `after_session` of the one that held it last.

Events of outbound traffic have the twin as `source.address` and `source.port`, with
`network.direction: outbound` and no `source.ip`. The client of the session is in
`related.ip`. `destination.ip` is set only for a public address that is not one of the
sinkhole's. File events keep the ends of the session's connection, like other files.

A persona account's password is redacted in these events as in any other. What the intruder
sends of their own (a token in a URL, a password for their server) is kept. Stored objects
hold the bytes as they were, labelled `access=credential` when they hold a persona password.

**Where objects go.** While the session is open, into its recording. Otherwise into a
recording of their own, under the last session's id (or a new one when nobody is named). It
is sealed after `late_quiet_ms` without an object, or `late_max_age_ms`, and announced by a
`rshoney.connection` event (`twin-recording`) with its manifest, so that it expires like any
other.

**Bounds** (`outbound` in the node configuration, defaults in brackets). Nothing blocks the
fake internet. Per twin and window of `window_ms` (60,000): `events_per_window` (100) events
in full, plus `credentials_per_window` (50) credentials. The rest is counted per destination
(`destinations_per_window`, 32) and written as one `rshoney.anomaly`
(`twin_traffic_summarised`, action `twin-aggregate`). The node also has a rate of its own
(`node_events_per_second` 200, `node_event_burst` 2,000). `max_windows` (1,024). The queue
holds `queue_entries` (4,096) and `queue_bytes` (64 MiB). One session, or one late
recording, keeps `session_objects` (256) and `session_object_bytes` (64 MiB).
`max_late_recordings` (32), `store_timeout_ms` (30,000), `drain_ms` (10,000, at shutdown).
What is left out is counted, in the events and in the counters. A failed store is an anomaly
(`artifact_store_failed`), and the recorder's failure closes the twin gate as usual.

**Not recorded.**

- What happens inside the twin (processes, files).
- What the twin network drops before it reaches the fake internet.
- The node's own probe connections to the fake internet (known by their TCP address and port;
  a datagram from the same port is a twin's).
- Events over the bounds: only their counts, bytes and destinations.
- Objects over the limits of a recording: the first time is said (`artifact_limit`).

## Safety

- Kill switches (docs/07 §2.4, FR-51). All sources add up: the signed kill list (scopes
  `session`, `decoy`, `sensor`, `sensor_group`, `twin_farm`, `global`), the desired state (a
  draining, down or retired farm node; a paused or retired decoy; `sensors[].killed`;
  `twins_disabled`) and local ones (manual, `safety.kill_file`, a file named by decoy id in
  `safety.decoy_kill_dir`, SIGUSR1).
  - A stopped decoy (itself, its sensor, its group or the node) loses the sessions of every
    version of it and refuses new connections and datagrams. A session is registered before
    anything of it is recorded or answered, so one that starts meanwhile is never served. A
    session switch ends that session and destroys its twin.
  - A sensor or group switch also takes the sensor's tunnel key away (`frontend.kind:
    tunnel`); a sensor that is only `down` (unreachable) keeps it.
  - A twin-farm switch closes the twin gate and revokes the twins; replica traffic
    continues, and releasing it thaws the pool without an operator re-arm.
  - A cancelled session's service has 2 s to end before it is aborted.
  - A kill takes the session, or the node's twins, out of the fetch proxy's policy: no new
    fetch starts for it. A download already running is abandoned by `rsh-fakenet` when its
    policy no longer allows it.
- Time to effect: the list has its own loop, and no decoy build, pool resizing or tunnel
  update holds a stop back. Poll interval (at most 30 s) + fetch timeout (at most 20 s) + 2 s,
  while the control plane answers: within FR-51's 60 s; 17 s at the defaults. Checked on a
  manual clock with a build that hangs (`tests/it/kill_switches.rs`).
- The list is complete, so it releases too: only a **current** one (signed within
  `max_age_ms` by the node's clock) of the applied generation or a newer one replaces what is
  applied (table in `kill_list`). Every other verified list only adds its switches: an older
  generation (a restored control plane, a replay), a list signed too long ago, one signed
  further ahead than `max_clock_skew_ms`. Keep farm nodes on NTP: a node more than
  `max_age_ms` ahead releases nothing and says so. A switch of a scope the node does not know
  stops everything, and so do more added switches than it keeps (20 000); two switches with
  one id are both kept. Unreachable, unverifiable, stale or rolled-back lists keep the
  switches applied, fail `/readyz` with the reason and show in
  the metrics (Monitoring above).
- **A node nobody controls stops everything.** During a control-plane outage it runs on with
  what it has and warns once the newest list is older than `max_age_ms` (300 s). Once the
  newest list it heard was signed more than `dark_after_ms` (24 h) ago, less the tolerated
  clock error, and before it has heard any list, it stops everything
  (`control-plane-silent`) until a list is heard. Old lists played back do not move that
  date. It grows by the monotonic clock and is written to
  `<state_dir>/kill-switches.heard.json` at least every 60 s, so restarts and a clock set back
  do not reset it (a run shorter than 60 s on a frozen clock is not counted). Without
  `state_dir`, every start needs the control plane. Deploy the control plane before the farm:
  one that serves no kill list leaves a new node stopped.
- The applied list is kept in `<state_dir>/kill-switches.last.json` (file and directory
  synced) and applied at start before anything is served. A stored file that is there and
  cannot be used (empty, damaged, signed with a key that is no longer trusted) stops
  everything until a current list is accepted. A list that cannot be stored is applied,
  stored again at every poll and reported as `unsaved` until it is. After a restore of the control plane
  from a backup the older list only adds switches, until the control plane publishes past the
  node's generation (`deploy/runbooks/kill-switches.md`).
- The local files fail closed: a file or directory that cannot be read keeps the last known
  state and is reported (`/readyz`, `rsh_farm_kill_scan_failing`, `..._errors`). At the first
  look nothing is known yet: there, a read that fails for any reason but the file not being
  there engages the node switch. A kill directory with more than 4096 entries stops the node.
- Fail closed: a recorder storage failure (session sink error or recorder probe) or a
  failed containment probe closes the twin gate and freezes the pool; replica traffic
  continues (recorded best effort). The gate re-opens only by operator action
  (`TwinManager::rearm`) unless `twins.auto_rearm`.
- Outbound connections, all to configured addresses only: the NATS bus, the control-plane
  URL, the object store (`recorder.sink` endpoint), twin endpoints taken from twin leases,
  and the fake-internet probe on its loopback listener. No outbound connection is derived from
  request content; `tests/it/safety.rs` checks this at runtime (absolute URIs, CONNECT, Host,
  forwarding headers, HTTP/2 `:authority`) and statically (connect calls only in reviewed
  modules).

- Datagrams: no reflection (a reply or timer send goes only to a source that sent to that
  decoy address within `peer_window_ms`), bounded amplification (bytes out to a source ≤
  allowance + ratio × bytes in, replies and timers together), bounded state (`max_peers`,
  `max_pairs_per_peer`, aggregation `max_sources`), separate queue and budgets per surface
  and source so that a datagram flood or half-open stream flood on one surface leaves the
  decoy's other surfaces answering (`tests/it/core_datagram.rs`).
- Secrets (node token, object-store credentials, honey passwords, NATS password, the tunnel
  hub's private key and sensor pre-shared keys) never appear in logs, events, metrics,
  `--check` output or `Debug`; error messages name the file or variable, never the value
  (`tests/it/core_objects.rs`, `tests/it/core_node_token.rs`, `shared::auth` unit tests,
  `core_tunnel::key_material_never_leaks`, which scans a trace-level log capture). Every
  service suite has a sweep (`*honey_passwords_never*`) that sends the honey passwords in
  every place an attacker can put them and scans the published events and a TRACE log
  capture for them.
- Tunnel: the node sends a packet only to a remote address that first sent one to that decoy
  address through an authorised sensor that owns the address, within `flow_idle_ms`, back
  through that same sensor; packets a spoofed source could trigger (SYN-ACK, RST, ICMP, UDP)
  stay within `amplification_allowance_bytes + amplification_ratio × bytes in` per (remote,
  decoy address). Martian and decoy-address sources are never answered. Per-sensor rate,
  flow-table, per-stack queue and stack limits bound memory and time; every drop is counted
  (`core_tunnel`, the `flows` proptest, the dispatcher's arbitrary-packet unit test).
- Stream hand-over connects only to the endpoint of a lease the twin manager granted
  (`lease.endpoint(service)`); nothing from the session picks the address. A session or
  decoy kill switch ends the relay at once; the twin gate closing or the lease being revoked
  ends it within 250 ms (the gate is also polled); `core_handover` asserts under 2 s.
- Files actors write on rsh-vfs filesystems (the shell world, FTP, SMB shares) live in the
  state store (`shared::overlay`) and are saved at the end of every session, so a decoy
  rebuild or a node restart keeps them; files over a filesystem's `persist.externalise_over`
  stay in memory only (warned at build).
- Logs: `async_nats` is capped at `info` whatever `RUST_LOG` asks (a second, global filter
  that no directive lifts), because at trace level it logs every message with its payload,
  and event payloads carry captured credentials (`logging` unit tests).

## Tests

`cargo test` (in-process, port 0, in-memory bus/twin driver/sink, no internet; curl used when
installed): `e2e_http` (clear HTTP/1, TLS+HTTP/1, TLS+HTTP/2, curl, golden bytes, schema-valid
events, manifests verify, state across requests and sessions, honey login, degraded miss,
vuln annotations, honeytokens), `twin` (miss to a twin with both sides recorded, containment
and recorder failures), `twin_agent` (the farm starts without its agent, degrades misses and
uses twins once it answers; the listeners an agent's slots need), `state_store` (a state store that does not answer delays and loses
no event on a decoy with twins; what an actor showed is known after a restart of the node; the
variables of a handler that returns no response are saved), `mysql_marks` (the MySQL handshake
packet and the answer for another plugin are marked in the manifest and the events), `bus`
(outage, spool, recovery without loss or duplicates),
`reconcile` (add/change/remove, rollback, signature refusal, last good state across restart,
desired-state drain), `core_delivery` (delivered content served and reported, restart without
a control plane, only the affected decoys rebuilt, every refusal of a newer release or
catalogue, no local fallback, a damaged store, a full disk, rate-limit answers),
`kill_switches` (every scope of the signed list and its release; a node restarted in the
middle of an engaged switch;
unreachable, wrongly signed and unreadable lists; sessions of replaced decoy versions; a kill
during a rebuild, while a connection waits for a session slot and during twin acquisition; the
desired state's twin switch; unapproved egress; the time to effect on a manual clock;
datagrams and timer sends stopped and released by decoy, sensor, group and global kills; a
restart with an unusable stored list or an unreadable kill directory),
`safety` (kill switches, budgets and caps, panic isolation, drain,
no outbound, `--check` library and binary), `proptests` (arbitrary bytes to HTTP, HTTPS and a
datagram service), `core_datagram` (timer sends only to recent peers within the ratio, window
expiry, shutdown hooks on replacement and stop; flood on one surface leaves the others
answering, bounded state, aggregate summaries), `core_bus_contract` (headers, subjects,
sequences contiguous across a clean restart and increasing across a simulated crash, through
rsh-bus's in-memory JetStream double), `core_objects` (spool while the store is down and
drain, full-spool policies, leftovers after restart, a node recording to rsh-store's
in-memory double, credentials from files or environment and never shown), `raw_requests` (the stored raw requests and their marks; HTTP/2 trailers, reset uploads,
leaving clients, interim answers and requests the engine refuses), `s3_real` (below), `core_visibility`
(dropped-event reports, budget-refusal events per source and window), `core_reload` (editing
a document a service read rebuilds its decoy; other edits do not; a missing document rolls
back), `core_node_token` (bearer token on a local HTTPS control plane, refused and missing
tokens in `--check`), `core_pull` (a local HTTPS control plane that refuses connections,
answers HTTP errors, cuts the body, stays silent or serves what does not verify, and what is
counted; the alert gauges; one prefix per metric name), `core_check` (broken keys, checkpoint,
directories, spool, twin and bus files fail `--check`, and all but the bus files fail the start),
`core_tunnel` (TCP and UDP through a real sensor core and hub over
loopback with the attacker's true address; unknown and mis-keyed sensors; a sensor removed
from the desired state cut at the next reconcile, and served again on the running hub once
authorised again; a killed sensor cut and its sessions ended, an unreachable one not; a flood stays inside the bounds and replies
go only to senders; replies beyond the amplification budget refused; data listeners on
tunnel addresses; key-material canaries in logs, events, metrics, `Debug` and `--check`;
arbitrary outer and inner bytes; address conflicts; a blind handshake on a predictable-ISN
persona stays inside the amplification budget while an unpredictable persona serves a bulk
transfer at full speed; an edited stack persona reaches its running address without a
restart, the next replies carry it and an open connection survives), `core_handover` (twin first with both
sides recorded; refusal to the engine or closed; only lease endpoints; kill switches end
relays promptly; a twin with egress refused for a `deny_all` decoy). The service suites (`svc_*`) need `--features all-services`.
A service function that holds events by value can need hundreds of KiB of stack, and an
overflow aborts the node. Sessions of SMB, RDP and LDAP run on 768 KiB workers, SNMP and IKE
on 640 KiB, and command lines that recurse as deeply as the shell allows on a production
worker's 2 MiB. The bounds were measured on debug builds on macOS arm64 only.
`s3_real` talks to a real S3 store: it starts RustFS 1.0.7 (the image `deploy/dev` pins) in
a container on a loopback port and checks small and multipart objects, a store paused and
resumed, a wrong secret followed by a restart with the right one, and a node whose session
manifest is read back from the store. It prints `SKIPPED` without Docker or the image and
never pulls it; `rsh-farm-s3-<pid>` is removed afterwards.

## Verified against a real system vs assumed

Wire fidelity is the engines' and the profiles' business. The SSH twin hand-over is run
against OpenSSH 10.0p1 in a container as the twin, with real `ssh`, `sftp` and `scp` clients
(where the lab image is built); no virtual-machine twin was run. The captured service personas are
replayed through the farm against what their reference servers answered
(`tests/it/svc_*_captured.rs`): Redis 8.12.2, MySQL 8.4.13, PostgreSQL 18.7, vsftpd 3.0.5,
OpenSSH 10.0p1 and Postfix 3.10.13; what a replay leaves out is listed in its test and the
service's README. OpenLDAP 2.6.10 and Samba 4.22.11 are compared with their engines run in process: how close
the engines are to those references is the engines' matter (`svc_ldap_captured` names the
scenarios that differ from OpenLDAP). The captured TLS personas of `profiles/tls` are served
through the farm for HTTPS (Apache 2.4.72, nginx 1.30.9, WordPress 7.2.0: suite order and
ALPN are checked, the handshake bytes are rsh-tls's business), FTP, SMTP and LDAP. No
appliance was compared. Assumed here: delays rounded up to whole milliseconds on HTTP/1;
HTTP/2 requests of one connection are answered one at a time; an HTTP/2 answer with no
status code resets the stream; a miss with no degraded answer closes the connection without
an answer; the twin connection is reused while answers are length-delimited. Tunnel: the
sensor side is rsh-edge's `SensorCore` driven in process, not a deployed sensor on a real
segment; the stack's wire behaviour comes from rsh-netstack and the `netstack` persona the
test uses (`illustrative-alpha`, unverified); the uptime of each address is drawn from
`frontend.tunnel.uptime`, not from a captured system. The record of twins' traffic
(`tests/it/outbound.rs`) is run with the in-memory twin driver: the test connects to the
fake internet on loopback from the address the driver gives the twin. No Docker or virtual
machine twin was run, and no gateway listener. What the workers, the store and the console
do with these events was read in their code, not run.

## Known gaps

- Twins' outbound events have no `source.ip`, because the publishing stage takes the
  `source.ip` of an outbound event for one of the node's own addresses. So an erasure by
  attacker address does not reach them (they expire by retention), and a rule that needs
  `source.ip` does not see them. The SSH emulated shell's outbound events do set it.
- No default alert rule reads `rshoney.outbound`.
- `attribution`, `sessions`, `last_session_id`, `farm_node` and `connection` are extra keys
  of `rshoney.outbound`, not typed fields of `rsh-core`.
- On a twin shared by several sessions, the objects go to the recording of the latest one.
- A connection that waits in the fake internet's accept queue while its twin is taken back is
  accepted without a tag (`unattributed`), or, if another twin has been given to a session at
  the same address by then, with that twin's tag. The driver frees a VM's address only after
  its process is gone, so this needs a connection that stays queued while another VM boots and
  is given out.
- Delivery: a world generated again is published at a node's next pull. A node without
  `node.state_dir` does not pull the node catalogue. The HTTPS routes are exercised end to end by
  `rsh-api`'s tests, not against a deployed control plane.
- HTTP/2: a request that carries no body gets no interim (1xx) answer, because `rsh-http2`
  gives such a request's handler no writer; its event says `interim_not_sent` with how many
  were due. A stream reset before its handler first ran may be only counted
  (`requests_not_handled`), without its content.
- HTTP/2: a request the engine resets or refuses without an answer (over the stream limits,
  or malformed where the persona does not name a `respond` reaction) has no event of its
  own, because `rsh-http2` does not give its fields: it is only counted (`streams_refused`),
  and what it held may be only in the session's recording.
- HTTP/2: the body of a request the engine refuses is only in the session recording, and
  `request_truncated` says so only when the request declared one (`content-length`).
- The test `spoofed_flood_stays_within_budgets` (IKE) depends on the machine's speed and can
  fail on a loaded one; the likely reason is that the fixture's half-open exchanges expire
  (1.5 s) while the flood is still running.
- The HTTP profile runtime keeps its counters and flows in the state store: a request whose
  state cannot be read or written is a miss (`state_unavailable`), not the profile's answer,
  and waits as long as the store takes to fail. So an HTTP decoy is not served as itself
  while the store is away. This is not the twin-first memory, which holds nothing up.
- The `access=credential` mark is missing from uploads and mail that hold a persona password
  and from data forwarded over SSH. The mark is a label: names a client chooses are escaped in
  it (`access%3Dcredential`).
- A connection string or URL with more than 64 passwords, which the engines' reader stops
  at: SQL Server statements are read in pieces, so each is reported and cut. PostgreSQL
  reports the later ones of a statement and of a bound value as well (`past_reader_limit:
  true`), but not of a `Bind` the engine skips or refuses after a failed `Parse`, nor past
  its event size. MySQL credential events stop at 64 a string: the others stay in clear in
  the statement's events, counted (`passwords_not_reported`) and marked `access:
  credential`. A statement captured with such a string says `targets_omitted` (PostgreSQL).
- SMB: a manifest's `rules.max_depth` above 512 is refused at build, because `rsh-vfs` frees
  a tree recursively. The captured server accepts 2 049.
- Commands a client sent before it left are recorded behind a slow command for Telnet only;
  no other service has that case tested.
- Several of these paths are not covered against mutations: the `cut` flag, `stored_requests`,
  the anomaly of dropped requests, `answered: false` outside TDS and Telnet, and the shared
  SMB scope.
- Kill switches: the list names sensors and groups, not addresses; a node resolves them with
  the sensors and decoys of the last desired state it verified (and `frontend.tunnel`'s static
  sensors). A group switch fails towards stopping: a static sensor whose group the node does
  not know is stopped by any sensor-group switch in force. A switch on a sensor the node has
  never heard of stops nothing on this node; it is kept and applies if the sensor appears.
  Unknown sensors and groups are logged and counted (`kill_switch_unknown_targets`); the
  control plane is not told, the report has no field for it. A switch on a decoy the node does
  not serve is kept and applies if the decoy arrives. Nothing here was run against a
  deployed control plane: the list's signature, kind and wire form are shared code
  (`rsh_core::fleet::kill`), the HTTPS pull is the desired state's client.
- HTTP/HTTPS, SSH, Telnet, SMTP, IMAP, POP3, SNMP and IKE are attached; see `SERVICES.md`
  for the rest and what each engine needs.
- Raw requests: the manifest has no access field (the mark is in the label), captures are not
  marked, and the API and `rsh-lab` still take the body's digest for the request's.
- The S3 sink is tested against RustFS 1.0.7 over plain HTTP (`s3_real`), not against AWS S3,
  another server or a TLS endpoint (`ca_file` is not exercised against a server).
- SFTP `hard_link` lets a user link a file they do not own. Linux with
  `fs.protected_hardlinks=1` refuses that. Not captured (the capture only links over an
  existing name): assumed.
- `AuthPolicy::known_password` (rsh-base) still hands the clear password to engines that
  derive keys from it; removing it needs a proof-verification method in rsh-base and the
  engines moving to it.
- Stream hand-over beyond HTTP is twin first only (relay from the first byte); mid-session
  takeover exists only in HTTP (request replay) and RDP: no other engine hands back the bytes
  it consumed. Twin-first qualification uses what *earlier* sessions of the actor key showed
  on the decoy (accepted credentials, commands, HTTP exploit stages, MySQL misses after a
  honey login, an SSH twin given to it); the current session's own credentials come after its first byte. It is held
  in memory (4096 actors) and in the state store (`twins.actor_memory_secs`), so it survives
  a restart only with `state.kind: bus_kv`. With `state.actor_key: none` nothing is remembered
  (warned at start and by `--check`).
- Twin-first memory and the state store: publishing an event never waits for the store, which
  is read and written by tasks of their own. A decision (stream hand-over, RDP, an HTTP miss)
  waits for the read for 2 s at most; after a read that fails or is not answered in time the
  store is left alone for 10 s, and connections judged meanwhile have only what the process
  remembers. A write that fails is made again at the actor's next login or command, not
  before; a node that stops waits up to 5 s for the writes in flight. SSH forwarding does not
  wait: it decides on what has been read since the connection opened. Tested with a store that
  hangs in process and with the manager's unit tests, not against a NATS server that is away.
- Egress: `controlled_callback` is not provided: a decoy that asks for it is refused, at
  build and by `--check`. `fetch_proxy` needs the twin's
  traffic tied to its session (the sources the driver names for the twin, a fixed
  `network.twin_address`, or a twin gateway naming the twin in a PROXY header). Each granted decoy has its own fetch policy (its grant's size,
  count and scheme limits); a fetch that cannot be attributed falls under the strictest of
  them all, and the node policy's rate stays the ceiling for every decoy together.
- Twin pools: a kind no desired pool names returns to its configured warm count; the desired
  `max_size` caps sessions in use, not the kind's `max_twins`. A virtual-machine image's
  digest is what `twins.identities` declares, not measured. No VM driver was run.
- Twin default route (Docker `gateway`): the fake internet's `listen.gateway[].trusted_peers`
  must be written by the operator (the gateways' uplink addresses are not known before they
  start).
- Honeytokens: minted values need the platform keyring on the node (a secret shared with the
  pipeline); without it values are derived locally and trips are recognised only through
  the node key. Minted tokens carry no discriminator (every session sees one value). The
  registry (`state_dir/honeytoken-registry.jsonl`) holds the planted values; two tokens whose
  placement numbers collide share one placement (and value); a registry write that fails
  while serving is logged and the value is kept for the life of the process only.
- A verdict covers one request: a request after the handshake, on the same connection and
  without `Authorization`, has none (the profile keeps the login with its own session or flow
  state). The farm verifies a Digest login the engine captures against the honey accounts and
  reports it accepted or rejected; the profile sees that verdict (and answers a login) only
  where its extractor has a `digest` scheme.
- WASM handler state lives in the node's state store (not shared between nodes unless
  `state.kind: bus_kv`); `state.kind: bus_kv` with NATS needs the bus reachable at start.
  `handler_state.session_ttl_secs` and `actor_ttl_secs` count from the last time the handler
  saved. The changes of a handler that returns no response are saved by the farm
  (`handler_state: kept` in the request's event) if the handler had read its state, over what
  it read; `rsh-profile` itself does not commit them.
- Profile early answers (`respond_before_body`) are skipped for twin-attached sessions and
  requests carrying NTLM/Negotiate, and are not replayed to a twin. Credentials the engine
  captures on an early-answered request are reported at the next request or at session end.
- HTTP/2: the answer's timing is approximated (first byte before HEADERS, the rest spread
  evenly over the DATA frames); an early answer leaves
  the unread body to the engine whatever the route's body fate. Extended CONNECT tunnels are
  never relayed: a 2xx answer opens the stream, whose bytes are kept as an artifact.
  Server push: a request the HTTP/2 persona promised (`StreamMeta.pushed_from`) is the
  decoy's own (`HttpSession::pushed`): no `rshoney.http` request event, request or miss
  metrics, credential capture, exploit stage, twin relay or replay history; the profile
  answers it through its normal path (its own state may step, as for any request); the
  recording gets an `http2_push` note (promised stream, parent stream, method, target,
  status, basis, route) and tokens a pushed answer plants carry `http2_pushed_from`. A
  pushed request the profile cannot answer gets no answer on the promised stream
  (`ResponsePlan::NoResponse`; no reset code is invented), never a closed connection.
- Shared-world quotas: `actor_quota` (rsh-vfs `VfsConfig`) is passed through unchanged in
  every filesystem config (SSH/Telnet `filesystem.config`, SMB `shares.*.config`, FTP
  `filesystem.config`); with `world_mode: private` it is ignored and the build warns.
- File handles: SMB opens and FTP uploads use rsh-vfs handles (opened at `CREATE` / transfer
  start, closed at `CLOSE` / transfer end and at every teardown); SMB handles are matched to
  engine opens by path because `rsh-proto-smb` exposes no open identity, and FTP downloads
  stay path-based (see the service READMEs).
- Windows `cmd` (`command_line.engine: cmd`, SSH and Telnet): runs only with a
  `cmd-dialect/<name>` the catalogue maps; no dialect ships with the farm.
- Recorder: with a durable sink the chain checkpoint is required (`recorder.checkpoint_file`,
  default `state_dir/recorder-chain.json`): a chain that cannot be recovered stops the node.
  The memory sink has no checkpoint; with an injected S3 uploader, recovery reads only the
  objects still in the spool.
- Tunnel frontend:
  - IPv6 decoy addresses are served (the persona must describe IPv6); the egress guard's
    spoofing check is IPv4 only, so every IPv6 reply stays inside the amplification budget.
  - Changes apply to the running stack (surface, persona); a stack persona that cannot be
    applied leaves the running one and is retried at the next reconcile. A port that cannot
    be opened is reported on its endpoint; the address's other ports are served.
  - Sessions that end in a reset send a real RST (the stream's abort handle).
  - A stack persona with a predictable ISN (the illustrative one uses a counter) lets a
    spoofer complete blind handshakes; the egress guard then budgets every packet of those
    addresses, so a legitimate bulk transfer to them is slowed to the amplification budget
    too. Real personas should use random or hashed-clock ISNs; `--check` warns.
  - Data listeners are ports of the address's own stack (same IP ID, timestamps and ISN
    sequence), opened in its surface while they live and for 10 s after.
  - A revoked sensor key authorised again is reinstated on the running hub; `hub_restarted`
    (now rsh-core's `hub_restarted` action) is no longer emitted. Events queued for the bus
    are bounded (`limits.bus_queue`); beyond that they are counted (`events_unpublished`),
    kept in the local ring and logged.
