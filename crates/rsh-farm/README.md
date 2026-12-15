# rsh-farm — the farm node

The process that *is* the decoys. It converges on the signed fleet desired state, accepts
connections for the decoys assigned to it, runs every connection through one recorded and
instrumented session pipeline, serves the protocol (today HTTP/HTTPS backed by the profile
runtime), hands unanswerable sessions to a twin when policy allows, and enforces the kill
switches and the fail-closed twin gate. A farm node holds only a write-only bus credential and
never accepts pushed configuration: it pulls a signed document and verifies it.

## Layout

| Module | Role |
|---|---|
| `config` | `NodeConfig`: one YAML file plus `RSH_*` overrides; `validate()` |
| `desired` | `DesiredStateManager`: file or control-plane URL (reqwest + rustls/ring), Ed25519 verification against pinned keys, rollback protection, last good state on disk |
| `catalog` | Local documents by name: personas, profile bundles (manifest hash, optional digest pin, signature slot), TLS personas, certificates (generated once, cached under the state dir), HTTP/2 and NTLM personas |
| `decoy` | `BuiltDecoy`: one immutable decoy version (routes, session token, kill state) |
| `reconcile` | `Reconciler`: per-decoy build, atomic routing-table swap, rollback to the previous version on failure, report |
| `frontend` | `Frontend` trait (streams + sans-IO datagram channel, decoy resolved from the local address); `socket` (kernel sockets, `bind_map`, ephemeral ports for tests), `channel` (in-memory) |
| `budget` | Global slots (accept back-pressure), per-source budget, per-decoy cap |
| `session` | `Pipeline`: ids, recorder, counters, connection-open event, service in its own task (panic isolation), max duration, recording finished, summary event with the manifest reference |
| `events` | `BusEventSink` over rsh-bus `SpoolingPublisher` (never blocks, spools to disk, replays); `Emitter` stamps decoy, session, source, node and response-source annotations |
| `services` | `Service`/`ServiceInstance` traits, `registry`, `http/` (see `SERVICES.md`) |
| `shared` | `auth::HoneyAuth` (AuthPolicy from persona accounts), `state` (per-actor store: memory or bus KV), `handlers` (WASM host via rsh-script), `tls` (handshake capture → TLS events), `honeytokens` |
| `twin` | `TwinManager` over rsh-twin (pool, qualification, probes), `TwinGate` (fail-closed), recorder and fake-internet probes |
| `safety` | Node and per-decoy kill switches (manual, desired state, kill file, kill directory, SIGUSR1) |
| `metrics`, `ops` | Counters and gauges; `/metrics`, `/healthz`, `/readyz` on a separate loopback listener |
| `check` | `--check`: validates config, signature, catalogue and every decoy build without binding anything |
| `node` | `Node::start(config, NodeOptions) -> NodeHandle`; `NodeHandle::shutdown()` drains with a deadline |

## Public API

```rust
let handle: NodeHandle = Node::start(config: NodeConfig, options: NodeOptions).await?;
// NodeOptions { env, publisher, kv, object_sink, frontend, sources, services,
//               twin_probes, manifest_signer, ops, signals } — NodeOptions::new(env)
handle.poll_now().await -> Result<Option<ReconcileReport>, FarmError>;
handle.report() / generation() / bound(&Endpoint) / readiness() / metrics_text();
handle.safety() -> &Arc<Safety>;  handle.sync_safety();  handle.twins();
handle.shutdown().await -> ShutdownReport { drained, cancelled };
rsh_farm::check::check(&NodeConfig, Arc<dyn Env>).await -> CheckReport;

pub trait Frontend { fn name(); fn set_endpoints(Vec<Endpoint>) -> Vec<EndpointStatus>; fn bound();
                     fn take_inbound() -> Option<mpsc::Receiver<Inbound>>; fn counters(); fn shutdown() }
pub trait Service { fn name(); fn protocols(); fn transports(); fn build(&DecoyContext) -> Arc<dyn ServiceInstance> }
pub trait ServiceInstance { fn profile(); fn warnings(); fn serve(io, SessionCtx) -> SessionEnd; fn datagram(DatagramIn, SessionCtx) -> Vec<Bytes> }
```

Binary: `rsh-farm --config /etc/rsh-farm/farm.yaml` (or `RSH_FARM_CONFIG`), `--check` prints a
JSON `CheckReport` and exits 0 only when usable. JSON logs on stderr (`RUST_LOG`). SIGTERM or
SIGINT drains; SIGUSR1 engages the node kill switch.

## Configuration reference

Top-level sections (all `deny_unknown_fields`): `node` (name, state_dir, assignment
`all`/`labelled` on label `rsh.farm-node`), `desired_state` (file | url + ca_file,
poll_interval_ms, timeout_ms, max_document_bytes, trusted_keys `key_id → hex`), `catalog`
(personas, bundles `name@version → path | {path, sha256}`, bundle_keys,
require_bundle_signature, tls_personas, certificates, h2_personas, h2_by_profile,
ntlm_personas, ntlm_by_profile, plus `*_dir` variants), `frontend` (kind `socket`, bind_map,
ephemeral_ports, accept_queue, max_datagram_bytes), `limits` (max_sessions,
max_sessions_per_source 64, max_sessions_per_decoy 512, max_session_ms 30 min,
drain_deadline_ms 10 s, over_budget `close`/`reset`, max_datagrams_in_flight), `bus` (kind
`memory`/`nats`, nats, spooling, subject_prefix, redact_secrets), `recorder` (sink
`memory`/`dir`, config, signing_key_file, key_id), `state` (kind `memory`/`bus_kv`,
max_entries, bucket, actor_key `source_address`/`source_prefix`/`none`), `twins` (driver
`memory`/`docker`, pool, kind_by_pool, node_rules, watchlist, exchange, replay limits,
maintain_interval_ms, auto_rearm), `fakenet`, `safety` (kill_file, decoy_kill_dir,
check_interval_ms), `ops` (listen, default 127.0.0.1:9101; non-loopback refused unless
allow_non_loopback), `http` (default_conn_policy, store_bodies_from, handlers),
`honeytokens` (values, key_file, derived_hex_digits).

Environment: `RSH_NODE_NAME`, `RSH_STATE_DIR`, `RSH_DESIRED_STATE_FILE`, `RSH_DESIRED_STATE_URL`,
`RSH_DESIRED_STATE_CA_FILE`, `RSH_METRICS_LISTEN`, `RSH_NATS_URL`, `RSH_NATS_USER`,
`RSH_NATS_PASSWORD` (read from the environment at connect time, never logged). `RSH_S3_*` are
accepted and reported as unused (no S3 sink yet).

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
close reason (`panic`, `max_duration`, …) and `rshoney.capture.manifest_sha256`.

## Safety

- Kill switches: node (manual, desired-state `FarmNode.state` draining/down/retired, kill file,
  SIGUSR1) and per decoy (manual, file in `decoy_kill_dir`). Engaging one cancels the decoy's
  sessions and resets new connections; a node kill also trips the twin gate.
- Fail closed: a recorder storage failure (session sink error or recorder probe) or a
  failed containment probe closes the twin gate and freezes the pool; replica traffic
  continues (recorded best effort). The gate re-opens only by operator action
  (`TwinManager::rearm`) unless `twins.auto_rearm`.
- Outbound connections, all to configured addresses only: the NATS bus, the control-plane
  URL, the object store (local directory sink today), twin endpoints taken from twin leases,
  and the fake-internet probe on its loopback listener. No outbound connection is derived from
  request content; `tests/safety.rs` checks this at runtime (absolute URIs, CONNECT, Host,
  forwarding headers, HTTP/2 `:authority`) and statically (connect calls only in reviewed
  modules).

## Tests

`cargo test` (in-process, port 0, in-memory bus/twin driver/sink, no internet; curl used when
installed): `e2e_http` (clear HTTP/1, TLS+HTTP/1, TLS+HTTP/2, curl, golden bytes, schema-valid
events, manifests verify, state across requests and sessions, honey login, degraded miss,
vuln annotations, honeytokens), `twin` (miss to a twin with both sides recorded, containment
and recorder failures), `bus` (outage, spool, recovery without loss or duplicates),
`reconcile` (add/change/remove, rollback, signature refusal, last good state across restart,
desired-state drain), `safety` (kill switches, budgets and caps, panic isolation, drain,
no outbound, `--check` library and binary), `proptests` (arbitrary bytes to HTTP, HTTPS and a
datagram service).

## Verified against a real system vs assumed

Nothing in this crate was compared with a real appliance; wire fidelity is the engines' and
the profiles' business. Assumed here: delays rounded up to whole milliseconds on HTTP/1;
HTTP/2 requests of one connection are answered one at a time; an HTTP/2 answer with no
status code resets the stream; a miss with no degraded answer closes the connection without
an answer; the twin connection is reused while answers are length-delimited.

## Known gaps

- Only HTTP/HTTPS is attached; see `SERVICES.md` for the rest and what each engine needs.
- No S3/object-store sink (directory sink only); no event for budget refusals.
- Honeytoken values are derived locally (`shared::honeytokens`), not minted by
  `rsh-honeytoken`, so trips are not recognisable fleet-wide without the node key.
- Twin pool sizing comes from node config, not from `DesiredState.twin_pools`.
- NTLM verdicts are not fed back to the profile runtime; WASM handler state is not
  snapshotted; `state.kind: bus_kv` with NATS needs the bus reachable at start.
- `frontend.kind` has only `socket`; the userspace stack (rsh-netstack) is a later adapter.
