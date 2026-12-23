# `redis` service (feature `svc-redis`)

Turns the `rsh-proto-redis` engine into a decoy surface (protocol `redis`, TCP). The engine
does the wire work: RESP2 and RESP3 (`HELLO`), inline commands, pipelining, the command table
and replies, the keyspace. This service supplies the documents the engine runs from, decides
credentials from the decoy's honey accounts, keeps a private keyspace per actor, and turns
engine events into node events. It never binds or listens and never acts on the host.

| Module | Role |
|---|---|
| `mod.rs` | `RedisService` / `RedisInstance`: loads the documents, builds the engine handler of each session |
| `descriptor.rs` | the service descriptor |
| `keyspace.rs` | per-actor keyspaces kept in the node's state store (`shared.state`) |
| `telemetry.rs` | engine events → `rsh_core` events; the sink that receives would-be dump files |
| `crate::shared::dbcommon` | helpers shared with `tds` (in `src/shared/`): descriptor loading, `${fact:…}` placeholders, the bounded event pump, credential redaction, anomaly/outbound/file events |

Public API: `services::redis::service() -> Arc<dyn Service>` (the registry calls it);
`RedisInstance::build(&DecoyContext) -> Result<RedisInstance, String>`.

## Descriptor reference

Every document is named; a missing one is a build error naming it (`redis/<profile>`,
`redis-persona/<name>`, `redis-seed/<name>`), never a default.

```yaml
# descriptor("redis", <profile name>)
persona: illustrative-redis-persona   # redis-persona/<name>: rsh_proto_redis::RedisPersona —
                                      # banner, HELLO map, INFO sections, command table,
                                      # CONFIG values, error wording, limits, timeouts, pacing,
                                      # auth (password / ACL users), protected mode, persistence
seed: illustrative-seed               # redis-seed/<name>; absent: an empty keyspace
facts:                                # values of ${fact:<name>} in the persona text
  os: { decoy_fact: kernel.release }  #   a path in the decoy's fact tree (never accounts.* or
  executable: { decoy_fact: kv.executable }   #   certificates.*); missing fact = build error
  run_id: { kept: { octets: 20 } }    #   random, hex, kept per decoy (catalog.persistent);
                                      #   also the server's run id (absent: generated the
                                      #   same way under the name `run_id`)
  # name: { value: "literal" }
keyspace:                             # required
  max_actors: 64                      #   actors held in memory at once (engine LRU beyond)
  max_keys: 256                       #   keys per actor
  max_bytes: 65536                    #   bytes per actor
  keep_secs: 86400                    #   how long a saved keyspace lives in the state store
  max_saved_bytes: 262144             #   largest saved keyspace (beyond: left out, named)
capture:                              # node side, not visible to the client (defaults shown)
  event_queue: 1024                   #   events queued to the bus; beyond: dropped and counted
  credential_wait_ms: 1000            #   longest wait for room in that queue before the next
                                      #   command (64 more slots are for credential events)
  max_queued_bytes: 33554432          #   captured content waiting to be stored
  max_file_bytes: 16777216            #   would-be dump file kept (also capped by the persona)
basis: synthetic                      # exact | class | degraded | synthetic (event labelling)
```

The server's run id and TCP port are deployment facts: whatever the persona says (a captured
persona carries the reference's run id and port), the decoy reports its own run id (the
`run_id` fact, generated and kept per decoy when the descriptor names none) and the
surface's port.

Packet and bulk sizes, pipeline depth (the query buffer), inline length, session and idle
time come from the persona's `limits` and `timeouts`; keys and bytes per actor from
`keyspace`.

## Behaviour

* **Credentials.** `AUTH` and `HELLO … AUTH` are decided by `HoneyAuth` (accounts listing
  `redis` or `*`). A persona without a password (`auth.required: false`) still reports every
  attempt. Each attempt is a `rshoney.credential` event; a secret that proves any persona
  account's password is replaced by `redacted` (`secret_redacted: account_password`), the
  check going through `HoneyAuth::decide` (the service never reads a password).
  Any other password on a command line (`MIGRATE … AUTH`, `CONFIG SET requirepass`,
  `ACL SETUSER`, an `AUTH` that was not carried out) is reported by the engine as a credential
  too: refused (nothing was checked), `via` naming where it was. It is in that event only.
* **Commands.** Every command is a `rshoney.db` transaction event: name as sent, arguments,
  outcome and the reply's error. The engine cuts the secrets it reports in credential events,
  where they stand; the farm cuts only the persona's account passwords.
* **Keyspace.** One principal key per actor (the source address unless the node names the
  actor); overlapping sessions of one actor share live state; at each session end the
  difference with the seed is saved to the state store, chunked and digested; the overlay
  is dropped from memory when the actor's last session ends.
* **Saving.** One save of an actor at a time on a node, each of the view as it then is, the
  record written by compare-and-set. When another writer (another node) saved since these
  sessions last saw the store, only the keys they changed are applied over what is there:
  per key the last save wins. After 4 lost races the save is reported as not made. A key
  that did not load here (overlay bounds) stays in the saved state.
* **Over `max_saved_bytes`.** The server state and the deletions go in first, then strings,
  hashes, lists and sets, then sorted sets and streams, each as long as it fits. What is left
  out is named in the `keyspace_not_saved` anomaly (the first 8 keys, 64 characters of each)
  and stays unsaved until it fits.
* **Captured, never carried out.**
  * `CONFIG SET dir/dbfilename` + `SAVE` (or another persistence trigger the engine reports): the engine renders the would-be file into
    the session's sink (bounded); it is stored in the recording, never on the host, and
    becomes a `rshoney.file` event plus an anomaly `file_write_attempt` naming the path.
  * `REPLICAOF`/`SLAVEOF host port`, `MIGRATE host port …`, `CLUSTER MEET`, `FAILOVER TO`:
    no connection; anomaly `replication_target` / `outbound_target` and a
    `rshoney.outbound` event with verdict `denied` and the named target.
  * `MODULE LOAD`, `CONFIG SET` (anomaly `config_set`, secret values redacted), `DEBUG`,
    `MONITOR`, other admin commands: anomalies. `EVAL`/`FUNCTION`: a `rshoney.command`
    event (interface `lua`), never executed; the answer comes from the persona.
* Protocol errors, anomalies and the protected-mode refusal become `rshoney.anomaly` events.
* `ctx.cancel` is the engine's shutdown signal; the close reason is then `cancelled`.

## Events

| Engine event | Node events |
|---|---|
| `Command` | `rshoney.db` (transaction) |
| `Credential` | `rshoney.credential` |
| `ClientInfo` | `rshoney.db` `client_info` (HELLO protocol, client and library names) |
| `Persistence` | `rshoney.file` (stored) + anomaly `file_write_attempt` |
| `ReplicationRequest` with a master | anomaly `replication_target` + `rshoney.outbound` (denied) |
| `Admin` MIGRATE / CLUSTER MEET / FAILOVER TO | anomaly `admin_command`, `outbound_target` + `rshoney.outbound` |
| `ModuleLoad`, `ConfigSet`, `Monitor`, other `Admin` | anomalies |
| `Script` | `rshoney.command` (interface `lua`) |
| `ProtocolError`, `Anomaly`, `ProtectedModeRefusal` | anomalies |

Anomaly codes of the service itself: `keyspace_not_loaded`, `keyspace_not_saved`.

## Verified and assumed

* Tests: `cargo test --features svc-redis` (`--lib services::redis` and `--test it
  svc_redis::`). They prove: authentication and redaction (no account password in anything
  published), the command table, inline and pipelined commands, two descriptors answering
  differently on the wire, a missing descriptor refusing the decoy with a message naming it,
  per-actor keyspaces across sessions and decoy rebuilds, the dump file stored and no host
  file written, a listener on the named replication/migration address seeing no connection,
  prompt cancellation, and arbitrary bytes (proptest, 48 cases, plus an 8 MiB flood) never
  panicking and always ending the session.
* **Not verified against a real Redis or a real `redis-cli`**: none was installed and no
  image was present on the test machine; `redis_cli_when_available` runs `redis-cli` (PATH,
  or the local image `RSH_FARM_REDIS_IMAGE`, default `redis:8-alpine`, never pulled) when
  present and skips otherwise.
* All personas and seeds used by the tests are illustrative (`tests/fixtures/svc-redis/`,
  and rsh-proto-redis's fixtures in place). No product profile ships with this service.

## Gaps

* No engine-level pipeline depth bound other than the persona's query buffer.
* The facts tree also carries account passwords; `${fact:accounts…}` is refused here, but
  the node could drop them from the tree for every service.
* Redaction is by equality with an account password (whole argument), not by substring.
