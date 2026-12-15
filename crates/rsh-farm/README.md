# rsh-farm — the farm node

The process that *is* the decoys. It converges on the signed fleet desired state, accepts
connections for the decoys assigned to it, runs every connection through one recorded and
instrumented session pipeline, serves the protocol (today HTTP/HTTPS backed by the profile
runtime, and the shell, mail and datagram services listed in `SERVICES.md`), hands
unanswerable sessions to a twin when policy allows, and enforces the kill
switches and the fail-closed twin gate. A farm node holds only a write-only bus credential and
never accepts pushed configuration: it pulls a signed document and verifies it.

## Layout

| Module | Role |
|---|---|
| `config` | `NodeConfig`: one YAML file plus `RSH_*` overrides; `validate()` |
| `desired` | `DesiredStateManager`: file or control-plane URL (reqwest + rustls/ring, `Authorization: Bearer` node token), Ed25519 verification against pinned keys, rollback protection, last good state on disk |
| `catalog` | Local documents by name: personas, profile bundles (manifest hash, optional digest pin, signature slot), TLS personas, certificates (generated once, cached under the state dir), HTTP/2 and NTLM personas, service descriptors; `ReadScope` records the documents a build read |
| `decoy` | `BuiltDecoy`: one immutable decoy version (routes, session token, kill state, documents read); `input_fingerprint` |
| `reconcile` | `Reconciler`: per-decoy build, atomic routing-table swap, rollback to the previous version on failure, report; `stale()` lists decoys whose inputs changed on disk |
| `frontend` | `Frontend` trait (streams; datagrams on a channel of their own; decoy resolved from the local address); `socket` (kernel sockets, `bind_map`, ephemeral ports for tests), `channel` (in-memory) |
| `budget` | Global slots (accept back-pressure), per-source budget, per-decoy cap, per-surface cap |
| `datagram` | Datagram budgets (`InFlight`: per surface, per source), `PeerGuard` (no reflection, bounded amplification, for replies and timer sends), `DatagramTelemetry` (aggregation of the node's per-datagram events) |
| `session` | `Pipeline`: ids, recorder, counters, connection-open event, service in its own task (panic isolation), max duration, recording finished, summary event with the manifest reference; datagram path (guard, aggregate sessions, unsolicited sends) |
| `events` | `BusEventSink` over rsh-bus `SpoolingPublisher` (never blocks, spools to disk, replays; `Rsh-Producer-Id`, per-producer sequence); `Emitter` stamps decoy, session, source, node and response-source annotations; `event_dropped` |
| `sequence` | `EventSequencer`: strictly increasing `event.sequence` per producer, never reused across restarts (block reservation on disk) |
| `objects` | S3-compatible recording sink (`S3SinkConfig`, rsh-store `S3ObjectStore`) behind `SpoolingObjectSink` (bounded local spool, drained later, explicit full policy) |
| `refusals` | `RefusalReporter`: rate-limited `budget_refused` events |
| `services` | `Service`/`ServiceInstance` traits, `registry`, `http/` (see `SERVICES.md`) |
| `shared` | `auth::HoneyAuth` (AuthPolicy from persona accounts; native CRAM-MD5, APOP and NTLM verification, `ProofVerifier` registry), `state` (per-actor store: memory or bus KV), `handlers` (WASM host via rsh-script), `tls` (handshake capture → TLS events), `honeytokens` |
| `twin` | `TwinManager` over rsh-twin (pool, qualification, probes), `TwinGate` (fail-closed), recorder and fake-internet probes |
| `safety` | Node and per-decoy kill switches (manual, desired state, kill file, kill directory, SIGUSR1) |
| `refusals`, `metrics` | see above; counters for every refusal, drop and guard decision |
| `metrics`, `ops` | Counters and gauges; `/metrics`, `/healthz`, `/readyz` on a separate loopback listener |
| `check` | `--check`: validates config, signature, catalogue and every decoy build without binding anything |
| `node` | `Node::start(config, NodeOptions) -> NodeHandle`; `NodeHandle::shutdown()` drains with a deadline |

## Public API

```rust
let handle: NodeHandle = Node::start(config: NodeConfig, options: NodeOptions).await?;
// NodeOptions { env, publisher, kv, object_sink, object_uploader, frontend, sources, services,
//               twin_probes, manifest_signer, ops, signals } — NodeOptions::new(env)
handle.poll_now().await -> Result<Option<ReconcileReport>, FarmError>;  // also reloads changed documents
handle.reload().await -> Option<ReconcileReport>;                       // same as SIGHUP
handle.report() / generation() / bound(&Endpoint) / readiness() / metrics_text();
handle.datagram_state() -> (GuardStats, TelemetryStats);  handle.object_spool();
handle.safety() -> &Arc<Safety>;  handle.sync_safety();  handle.twins();
handle.shutdown().await -> ShutdownReport { drained, cancelled };
rsh_farm::check::check(&NodeConfig, Arc<dyn Env>).await -> CheckReport;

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

## Configuration reference

Top-level sections (all `deny_unknown_fields`): `node` (name, state_dir, assignment
`all`/`labelled` on label `rsh.farm-node`), `desired_state` (file | url + ca_file +
token_file, poll_interval_ms, timeout_ms, max_document_bytes, trusted_keys `key_id → hex`),
`catalog`
(personas, bundles `name@version → path | {path, sha256}`, bundle_keys,
require_bundle_signature, tls_personas, certificates, h2_personas, h2_by_profile,
ntlm_personas, ntlm_by_profile, descriptors, plus `*_dir` variants), `frontend` (kind
`socket`, bind_map, ephemeral_ports, accept_queue, datagram_queue 1024, max_datagram_bytes),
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
`memory`/`docker`, pool, kind_by_pool, node_rules, watchlist, exchange, replay limits,
maintain_interval_ms, auto_rearm), `fakenet`, `safety` (kill_file, decoy_kill_dir,
check_interval_ms), `ops` (listen, default 127.0.0.1:9101; non-loopback refused unless
allow_non_loopback), `http` (default_conn_policy, store_bodies_from, handlers),
`honeytokens` (values, key_file, derived_hex_digits).

Environment: `RSH_NODE_NAME`, `RSH_STATE_DIR`, `RSH_DESIRED_STATE_FILE`, `RSH_DESIRED_STATE_URL`,
`RSH_DESIRED_STATE_CA_FILE`, `RSH_DESIRED_STATE_TOKEN_FILE`, `RSH_METRICS_LISTEN`,
`RSH_NATS_URL`, `RSH_NATS_USER`, `RSH_NATS_PASSWORD` (read from the environment at connect
time, never logged), `RSH_S3_ENDPOINT`, `RSH_S3_REGION` (override the S3 sink; reported as
unused when the sink is not `s3`), `RSH_S3_ACCESS_KEY_ID`, `RSH_S3_SECRET_ACCESS_KEY` (used
when the sink names no credential file; read at start, never logged).

**Recording sink `s3`.** `recorder.sink: {kind: s3, endpoint, region (us-east-1), bucket,
key_prefix, path_style (true), access_key_id_file, secret_access_key_file, ca_file,
expirable (false), request_timeout_ms (60000), spool: {dir, max_bytes (1 GiB), max_objects
(100000), on_full: refuse | drop_oldest, retry_initial_ms (500), retry_max_ms (30000)}}`.
Every object is written to the local spool first (`tmp/`, then `ready/<sha256>`), so a
session never waits for the store; a drainer uploads oldest first with exponential backoff
and deletes after the store acknowledged it (the store verifies the digest). Unfinished
writes are deleted at start; finished ones left by an earlier run are uploaded. When the
spool is full, `refuse` fails the commit (the recorder reports a storage failure and the twin
gate closes) and `drop_oldest` deletes the oldest waiting object; both are counted
(`objects_spool_refused`, `objects_spool_evicted`). Credentials come from the files or the
environment variables above; errors name the file or variable, never the value; `--check`
builds the client.

**Node token.** With `desired_state.url`, `token_file` is required: its content (trimmed,
visible ASCII, at most 4 KiB) is sent as `Authorization: Bearer <token>` on every pull and
re-read at each pull (rotation in place). HTTP 401/403 is reported as `node token: the
control plane refused this node's token (HTTP 401)`; `--check` reports it, or a missing or
malformed file, as an error even when a last good copy exists; the running node keeps its
current state and counts it (`desired_state_refused`).

## Persona and descriptor inputs (rule R1)

Nothing fingerprintable is a constant in this crate. Banners, bytes, headers, delays, TLS
behaviour, HTTP/2 settings and NTLM challenges come from: the persona (fact tree, accounts,
certificates), the profile bundle (routes, flows, packs, connection policy), the TLS persona,
the certificate template, the HTTP/2 persona and the NTLM persona named in the catalogue. The
test persona `tests/fixtures/illustrative-persona-gw-edge-01.yaml` is illustrative and marked
`UNVERIFIED`; the tests reference rsh-profile's, rsh-tls's and rsh-http2's illustrative
fixtures in place.

## Events

Every event carries `rshoney.decoy` (id, persona, profile, exposure), `rshoney.session`,
`source`/`destination`, the actor state key (`rshoney.actor.key`; rsh-core actor ids are
assigned later by attribution); connection events add `rshoney.connection.farm_node`. Answers carry `rshoney.response.source`
(`replica`/`twin`/`synthetic`) with `basis` `exact`/`class`/`degraded`/`twin`/`synthetic`
and the route. HTTP events add JA4H, the HTTP/2 client fingerprint (Akamai format), profile
annotations (credentials removed), vuln CVEs and attack stage, miss reason, twin refusal, and
`rshoney.capture.request_body_sha256`. Credentials go only in `rshoney.credential` events
(`honey_account`, `result`). TLS events carry JA3/JA4 and the stored ClientHello's hash.
Honeytokens planted by a route produce `rshoney.honeytoken` (`emitted`, keyed value hash).
Every session ends with a `rshoney.connection` `close` summary carrying byte counts, duration,
close reason (`panic`, `max_duration`, …) and `rshoney.capture.manifest_sha256`. Datagrams
beyond the per-source budget share an aggregate session closed by one summary
(`event.action: datagram-summary`, `rshoney.connection.aggregate` with counts of datagrams,
bytes, replies, timer sends and refused sends; overflow summaries carry no source). Node
anomalies (`rshoney.anomaly`, protocol `farm` or the engine): `budget_refused` (rate-limited
per source and window, plus a window summary) and `events_dropped` (a service queue dropped
events; a few events per session, never one per drop).

**Contract with the pipeline.** Every bus message carries `Content-Type`,
`Rsh-Schema-Version: 1`, `Rsh-Producer-Id: <producer id>` and `Nats-Msg-Id: <event id>`
(deduplication); the subject is `<subject_prefix>.<dataset suffix>`. `event.sequence` is
strictly increasing per producer id and never reused across restarts: the node reserves
blocks of 4096 numbers in `<state_dir>/event-sequence` (written atomically before use) and
writes the exact next number at a clean shutdown, so a clean restart continues without a
gap and a crash skips at most the rest of a block. Without a state directory the sequence
starts from the current time in microseconds. Two nodes must not share a producer id.

## Safety

- Kill switches: node (manual, desired-state `FarmNode.state` draining/down/retired, kill file,
  SIGUSR1) and per decoy (manual, file in `decoy_kill_dir`). Engaging one cancels the decoy's
  sessions and resets new connections; a node kill also trips the twin gate.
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
- Secrets (node token, object-store credentials, honey passwords, NATS password) never
  appear in logs, events, metrics, `--check` output or `Debug`; error messages name the file
  or variable, never the value (`tests/it/core_objects.rs`, `tests/it/core_node_token.rs`,
  `shared::auth` unit tests).

## Tests

`cargo test` (in-process, port 0, in-memory bus/twin driver/sink, no internet; curl used when
installed): `e2e_http` (clear HTTP/1, TLS+HTTP/1, TLS+HTTP/2, curl, golden bytes, schema-valid
events, manifests verify, state across requests and sessions, honey login, degraded miss,
vuln annotations, honeytokens), `twin` (miss to a twin with both sides recorded, containment
and recorder failures), `bus` (outage, spool, recovery without loss or duplicates),
`reconcile` (add/change/remove, rollback, signature refusal, last good state across restart,
desired-state drain), `safety` (kill switches, budgets and caps, panic isolation, drain,
no outbound, `--check` library and binary), `proptests` (arbitrary bytes to HTTP, HTTPS and a
datagram service), `core_datagram` (timer sends only to recent peers within the ratio, window
expiry, shutdown hooks on replacement and stop; flood on one surface leaves the others
answering, bounded state, aggregate summaries), `core_bus_contract` (headers, subjects,
sequences contiguous across a clean restart and increasing across a simulated crash, through
rsh-bus's in-memory JetStream double), `core_objects` (spool while the store is down and
drain, full-spool policies, leftovers after restart, a node recording to rsh-store's
in-memory double, credentials from files or environment and never shown), `core_visibility`
(dropped-event reports, budget-refusal events per source and window), `core_reload` (editing
a document a service read rebuilds its decoy; other edits do not; a missing document rolls
back), `core_node_token` (bearer token on a local HTTPS control plane, refused and missing
tokens in `--check`). The service suites (`svc_*`) need `--features all-services`.
No test talks to a real S3 store: the RustFS image is not present on the build machine
(only an untagged layer), and the task forbids pulling it.

## Verified against a real system vs assumed

Nothing in this crate was compared with a real appliance; wire fidelity is the engines' and
the profiles' business. Assumed here: delays rounded up to whole milliseconds on HTTP/1;
HTTP/2 requests of one connection are answered one at a time; an HTTP/2 answer with no
status code resets the stream; a miss with no degraded answer closes the connection without
an answer; the twin connection is reused while answers are length-delimited.

## Known gaps

- HTTP/HTTPS, SSH, Telnet, SMTP, IMAP, POP3, SNMP and IKE are attached; see `SERVICES.md`
  for the rest and what each engine needs.
- The S3 sink is tested against rsh-store's in-memory double only, not a real S3 or RustFS.
- `AuthPolicy::known_password` (rsh-base) still hands the clear password to engines that
  derive keys from it; removing it needs a proof-verification method in rsh-base and the
  engines moving to it.
- Stream hand-over between engines through `TwinManager` beyond HTTP (item 9 of the second
  pass) is not built.
- Honeytoken values are derived locally (`shared::honeytokens`), not minted by
  `rsh-honeytoken`, so trips are not recognisable fleet-wide without the node key.
- Twin pool sizing comes from node config, not from `DesiredState.twin_pools`.
- NTLM verdicts are not fed back to the profile runtime; WASM handler state is not
  snapshotted; `state.kind: bus_kv` with NATS needs the bus reachable at start.
- `frontend.kind` has only `socket`; the userspace stack (rsh-netstack) is a later adapter.
