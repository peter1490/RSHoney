# rsh-proto-redis

A persona-driven Redis server engine for RSHoney decoys. It speaks RESP2, RESP3 and inline
commands. It answers from a persona and a bounded, per-principal keyspace, and records
everything. It never binds, listens, executes, opens a file or connects anywhere.

## Public API

```rust
pub async fn serve_connection(
    io: impl rsh_base::Io,
    conn: rsh_base::ConnInfo,
    persona: Arc<RedisPersona>,
    handler: Arc<dyn RedisHandler>,
    env: Arc<dyn rsh_base::Env>,
) -> Result<RedisSummary, RedisError>;          // RedisError::Persona if validate() fails

pub trait RedisHandler: Send + Sync + 'static {
    fn on_event(&self, conn: &ConnInfo, event: &RedisEvent);
    fn auth_policy(&self) -> &dyn rsh_base::AuthPolicy;          // service name "redis"
    fn store(&self) -> &keyspace::Store;                          // shared by all connections of a decoy
    fn persistence_sink(&self) -> &dyn PersistenceSink;
    fn principal_key(&self, conn: &ConnInfo, principal: Option<&str>) -> String; // default: principal or peer IP
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;
}
pub trait PersistenceSink { fn open(&self, meta: &PersistMeta) -> Box<dyn PersistWriter>; }
pub trait PersistWriter: Send { fn write(&mut self, chunk: &[u8]); fn finish(self: Box<Self>, o: &PersistOutcome); }

RedisPersona::from_yaml(&str) -> Result<RedisPersona, PersonaError>   // parse + validate
keyspace::Store::from_yaml(seed, StoreLimits, now) / Store::new / Store::empty
RedisServices::new(Arc<Store>).with_observer(..).with_auth_policy(..).with_sink(..).with_shutdown(token)
MemorySink, DiscardSink, EventLog, NullObserver
resp::{Value, parse_request, parse_request_with, WireDialect, parse_value, Limits, ProtoError}
rdb::{write, crc64, RdbHeader}
REDACTED, Arg::redacted(len)                       // secrets withheld from events
keyspace::{Stats, CommandStat}, Store::stats()     // command and error statistics of a decoy
```

A captured persona of Redis 8.12.2 (official image) lives in
`tests/fixtures/captured-redis-8.12.2/` with its `PROVENANCE.md`; `examples/lab_candidate.rs`
serves it for the Golden Lab.

## Flow

The engine handles each connection in this order:

1. If the persona has `server.protected_mode` and the client is not on loopback, it sends the persona's refusal and closes the connection or keeps it open.
2. A read loop runs with a 16 KiB read buffer. It enforces the persona's query-buffer, input-byte and command-count bounds, an idle timeout (subscribers and `MONITOR` clients are exempt), the session deadline, write timeouts and the shutdown signal.
3. Every complete request in the buffer is answered, and the replies are flushed as one batch. A request is *pipelined* when it arrived in the same read as another request. At most `limits.max_pipeline` requests (default 1024) are answered per batch; the engine then writes what it has and yields before going on, so a deep pipeline cannot hold a worker.
4. Each request is dispatched in this order:
   1. `protocol.close_commands`: closes the connection silently.
   2. Monitor mode: commands with a `readonly`, `write` or `may_replicate` flag get `errors.monitor_keyspace` (when the persona has `replies.monitor_feed`); others are answered. A monitor client receives a `monitor_feed` line for each of its own commands, as the reference feeds a monitor its own commands; other sessions' commands are never shown.
   3. NOAUTH, when `auth.noauth_before_lookup` is set.
   4. Rename lookup and unknown command.
   5. Arity.
   6. Subcommand existence and arity.
   7. NOAUTH, by default.
   8. The RESP2 subscriber restriction.
   9. The `MULTI` queue.
   10. Execution: an exact-argument recorded reply wins; then the implemented command; then a recorded reply for any arguments; then the persona's `miss`.
5. Replies are `Value`s encoded for the session's protocol. RESP3 types are downgraded for RESP2, and RESP2 nulls become `_` in RESP3. `raw` replies are sent byte for byte.

### Implemented commands

| Group | Commands |
|---|---|
| Connection | PING, ECHO, QUIT, RESET, HELLO (with AUTH and SETNAME), AUTH (password-only and user + password), SELECT |
| Strings | GET, SET (NX, XX, GET, EX, PX, EXAT, PXAT, KEEPTTL), SETNX, SETEX, PSETEX, GETDEL, GETSET, MGET, MSET, INCR, DECR, INCRBY, DECRBY, APPEND, STRLEN |
| Keys | DEL, UNLINK, EXISTS, TYPE, KEYS, SCAN (MATCH, COUNT, TYPE). With `keyspace_layout`, keys sit in hash buckets and SCAN walks reverse-binary bucket cursors, KEYS lists bucket order; without it, the cursor is an index into the sorted keys, RANDOMKEY, DBSIZE, FLUSHDB, FLUSHALL, RENAME, RENAMENX |
| Expiry | EXPIRE, PEXPIRE, EXPIREAT, PEXPIREAT (NX, XX, GT, LT), TTL, PTTL, PERSIST |
| Hashes | HSET, HMSET, HSETNX, HGET, HMGET, HGETALL, HDEL, HEXISTS, HKEYS, HVALS, HLEN, HINCRBY |
| Lists | LPUSH, RPUSH, LPOP and RPOP (with count), LRANGE, LLEN, LINDEX |
| Sets | SADD, SREM, SMEMBERS, SISMEMBER, SCARD |
| Server | INFO (sections, `commandstats`, `errorstats`, `latencystats`, `keysizes`, module sections), COMMAND (no arguments, COUNT, INFO, DOCS, LIST from `command_table`), CONFIG (GET, SET, RESETSTAT, REWRITE), CLIENT (ID, GETNAME, SETNAME, SETINFO, INFO, LIST, KILL with the old and filter forms), TIME, LASTSAVE, ROLE |
| Abuse paths | SAVE, BGSAVE, SHUTDOWN, BGREWRITEAOF, REPLICAOF and SLAVEOF, MODULE (LOAD, LOADEX, LIST), EVAL, EVALSHA, FCALL and their `_RO` forms, SCRIPT (LOAD, EXISTS, FLUSH), FUNCTION LOAD, DEBUG, MONITOR |
| Pub/sub | (P\|S)SUBSCRIBE, (P\|S)UNSUBSCRIBE, PUBLISH, SPUBLISH |
| Transactions | MULTI, EXEC, DISCARD, WATCH, UNWATCH |
| Recorded or miss only | MIGRATE, SYNC, PSYNC, SWAPDB, FAILOVER, ACL and CLUSTER also raise an `Admin` event. Any other command in the table is answered only from a recorded reply or with the miss. |

### Abuse paths: never carried out

The engine records each of these in full and does none of them.

- **`CONFIG SET dir/dbfilename` followed by `SAVE`, `BGSAVE` or `SHUTDOWN`.**
  - Settings are session-local.
  - `dir` is checked against the optional virtual `persistence.existing_dirs`.
  - The would-be file is the attacker's view, serialised as an RDB-style dump. It is streamed to the `PersistenceSink`, capped at `limits.max_persist_bytes`.
  - The `Persistence` event carries the path, size and SHA-256 of the whole content. Nothing touches the host.
- **`REPLICAOF host port`.** The engine raises a `ReplicationRequest` event (an indicator for the fetch-proxy path) and never connects.
- **`MODULE LOAD path`.** The engine records the path and arguments in a `ModuleLoad` event. Nothing is loaded.
- **`EVAL`, `EVALSHA`, `FCALL` and `SCRIPT LOAD`.**
  - The engine computes the script's SHA-1 and records keys and arguments in a `Script` event. Scripts are never interpreted.
  - A `recorded` entry with `script_sha` answers the call; otherwise the persona's `miss` is sent.
  - `EVALSHA` of an unknown digest gets `errors.noscript`.
- **`DEBUG`, `FLUSHALL`, `FLUSHDB`, `BGREWRITEAOF`, `CLIENT KILL`, `MIGRATE`, `SYNC` and `PSYNC`.** These raise an `Admin` event. Flushes affect only the principal's overlay.
- **`MONITOR`.** Sets the client in monitor mode; with `replies.monitor_feed` it receives its own commands as the reference prints them, never another session's.
- **`SUBSCRIBE`.** Follows the protocol: confirmations are arrays in RESP2 and pushes in RESP3, and RESP2 subscribers are restricted to `protocol.pubsub_allowed`. A client that publishes to its own subscription receives the message.

## Persona reference

The persona is strict serde YAML: unknown fields are rejected and fields are required unless noted. Replies are single-key maps, or the bare words `nil` and `nil_array`:

- `{ simple: "…" }`
- `{ error: "…" }`
- `{ int: 5 | "{placeholder}" }`
- `{ bulk: "…" }`
- `nil`, `nil_array`
- `{ array: [...] }`, `{ set: [...] }`
- `{ map: [[k, v], …] }`
- `{ raw: "hex" }`

Templates accept the placeholders in `template::KNOWN`, and `{{`/`}}` for literal braces. Unknown placeholders fail to load.

| Section | Fields |
|---|---|
| `server` | `version`, `run_id`, `port`, `databases` (1–1024), `protected_mode` (optional: `{reply, close}`) |
| `protocol` | `max_proto` (2 or 3), `hello` (ordered `[name, reply]`), `noproto`, `inline`, `pubsub_allowed`, `close_commands` (optional), `verbatim_resp3`; optional: `wire` (`strict` default, or `redis`: the reference's parser quirks), `close_commands_drop_replies`, `version_not_integer`, `hello_syntax` |
| `auth` | `required`, `users`, `default_user`, `allowed_unauthenticated`, `noauth`, `wrongpass`, `not_configured`, `ok`, `hello_noauth`, `noauth_before_lookup` (optional), `failure_delay` (optional), `nopass_users` (optional: users that log in with any password) |
| `errors` | `args_format` (`{item, max_items, max_len, max_total?}`, renders `{args}`), every error reply (optional ones: `unknown_command_no_args`, `unrecognized_option`, `monitor_keyspace`, `no_such_client`, `invalid_master_port`), and `protocol.*` (malformed input; the connection closes after these; `query_buffer_exceeded`, `mbulk_count_too_big`, `bulk_count_too_big` are optional) |
| `commands` | `{name, arity, flags, first_key, last_key, step, acl_categories?, subcommands?: [{name, arity, flags?}]}`. Optional when `command_table` is given |
| `command_table` | Optional: the reference's RESP3 `COMMAND` and `COMMAND DOCS` replies, deflated and base64-encoded (`info`, `docs`), and the packed `COMMAND LIST` names (`list`). Answers COMMAND byte for byte and fills `commands` |
| `protected` | Optional: `[{name, reply}]`, commands (or `container|sub`) refused before execution, as `enable-debug-command no` does |
| `command_info` | `{acl_categories, extended}`: the shape of `COMMAND` entries |
| `renamed` | `[{from, to}]`; an empty `to` disables the command |
| `config` | `[{name, value, settable, set_error?}]`. `CONFIG GET` does case-insensitive glob matching; `CONFIG SET` is per session; `config_echo_exact_name` (optional) echoes a single name as sent |
| `info` | `header`, `sections` (`{name, lines, keyspace, module?, module_name?, stats?: commands\|errors\|latency, keysizes?}`), `default_sections`, `keyspace_line` |
| `dynamics` | Base values behind the moving placeholders: uptime, clients, memory per key, commands, connections; optional `base_keyspace_hits`, `base_keyspace_misses` |
| `dynamic_values` | Optional: `{name, base, per_second?, per_command?, per_connection?, per_key?, jitter?, scale?, human?, from_start?}`, used as `{dyn.NAME}` |
| `stats` | Optional: line templates and the baseline of `cmdstat_*`, `errorstat_*`, `latency_percentiles_usec_*`; the decoy's own calls and errors are added live (at most `max_error_codes` codes, 128 by default) |
| `client_model` | Optional: query-buffer size, memory terms of `tot-mem`, reply-buffer sizes and timings, `flag_letters`, `mem_subscribed` |
| `keyspace_layout` | Optional: hash-table size, `max_load` and the known keys' buckets, for SCAN and KEYS order |
| `replies` | `pong`, `pubsub_ping`, `ok`, `queued`, `reset`, `save`, `bgsave`, `bgrewriteaof`, `replicaof`, `replicaof_no_one`, `module_load`, `module_list`, `debug`, `debug_default`, `shutdown` (absent: close silently; error: stay open), `monitor`, `role`, `client_info`, `lastsave`; optional `monitor_feed`, `role_replica` |
| `recorded` | `[{command, args?, script_sha?, reply}]` |
| `miss` | Reply to a known command with no answer |
| `persistence` | `rdb_version` (four digits), `aux`, `checksum`, `existing_dirs` (optional) |
| `limits` | Bulk, multibulk and inline sizes; query buffer; output buffer; input bytes; commands; recorded-argument size and count; MULTI queue; subscriptions; persistence bytes; scripts; `max_pipeline` (optional, default 1024) |
| `timeouts` | `idle_secs` (0: none), `session_secs`, `write_secs` |
| `pacing` | `command` and `miss` delay ranges (optional) |

### Seed descriptor

The seed is a YAML descriptor (see `tests/fixtures/illustrative-seed.yaml`):

- `note` and `databases: [{db, keys: [...]}]`.
- Each key is one of `string`, `string_hex`, `hash`, `list` or `set`, with an optional `ttl_secs`. A seed TTL re-arms: the key shows a countdown but never expires.
- `StoreLimits` bounds principals (least recently used evicted), overlay keys and overlay bytes per principal.
- A write that would exceed the bounds gets `errors.oom` and an `OverlayFull` anomaly.

## Telemetry

Every `RedisEvent` has `seq`, `elapsed_ms` and a typed, serde-serialisable `kind`:

- **Connection:** `SessionStart`, `ProtectedModeRefusal`, `SessionEnd{reason}`.
- **Client identification:** `ClientInfo` (from HELLO protocol and name, `CLIENT SETNAME`, `SETINFO` lib-name and lib-ver).
- **Credentials:** `Credential` (`rsh_base::CapturedCredential` with mechanism `password`, the `PasswordOnly` or `UserPassword` form, `via` set to `auth` or `hello`, and the decision).
- **Commands:** `Command` for every command, carrying:
  - the name exactly as sent, since casing is fingerprint material;
  - `Arg`s: text or hex up to `max_recorded_arg`, and a SHA-256 when the argument is longer. Secrets are withheld (text `[redacted]`, length kept): the password of `AUTH`, `HELLO … AUTH`, `MIGRATE … AUTH/AUTH2`, the `>`, `<`, `#`, `!` rules of `ACL SETUSER`, and `CONFIG SET requirepass/masterauth` values (also in `ConfigSet` events). Passwords presented to log in reach the farm only through `Credential` events;
  - `argc`, `inline`, `pipelined`, `db`, `authenticated` and the outcome.
- **Abuse:** `Persistence`, `ConfigSet`, `ReplicationRequest`, `ModuleLoad`, `Script`, `Admin`, `Monitor`, `Subscribe`, `Publish`.
- **Misses and errors:** `Miss`, `ProtocolError` (with the first 64 bytes of the offending input), `Anomaly`.

`RedisSummary` counts commands, inline and pipelined commands, misses, errors, abuse events, bytes and the peak buffered input.

## Verified and assumed

**Verified against Redis 8.12.2** (official image `redis:8.12.2-alpine`, lab reference
`redis-8.12.2`; see `tests/fixtures/captured-redis-8.12.2/PROVENANCE.md`):

- **The captured persona.** Banners, HELLO, the command table and docs, CONFIG (315 parameters,
  which are settable, the refusal texts), every INFO section and its order, statistics, CLIENT
  INFO/LIST and their buffer model, error texts, the keyspace's SCAN and KEYS order, and the
  RDB version were read from the reference's replies (sessions S1 to S5).
- **`tests/captured_reference.rs`** (plain `cargo test`, no Docker): 253 probes (connection,
  HELLO 2/3, AUTH, ACL, CONFIG GET/SET, CLIENT, COMMAND, INFO and sections, KEYS, SCAN, MODULE,
  SLAVEOF/REPLICAOF, SAVE/BGSAVE, EVAL, DEBUG, MONITOR, pub/sub, MULTI, inline commands,
  pipelining, malformed RESP, HTTP and TLS bytes) replayed against the engine and compared byte
  for byte, after normalising what varies between repetitions of the reference. 247 match; the
  6 that do not are listed in the test with their cause. With `RSH_REDIS_REFERENCE=host:port`
  the same test replays the restart-stable probes against a live reference.
- **The lab gate** (`rsh-lab diff` with `lab/corpus/redis`, 5 repetitions, the candidate behind
  the same Docker and socat path as the reference), the real clients of the reference image
  (`redis-cli`: 138 actions, including `--scan`, `--bigkeys`, `--memkeys`, `--rdb`;
  `redis-benchmark`), `rsh-lab tools` (nmap `-sV`: same verdict) and nmap `redis-info` (same
  fields) were run against both sides.
- **The `redis` crate 1.8.5** (`tests/interop_redis_rs.rs`) and the official image's
  `redis-cli` and `redis-check-rdb` (`tests/interop_docker.rs`, skipped without Docker).

**Assumed and not verified:**

- Engine bounds that are not reference values: the idle timeout (600 s; the reference has none),
  the 4 MiB query buffer, and the other `limits` and `timeouts`.
- Growth of the keyspace hash table past one key per bucket (`keyspace_layout.max_load`).
- The reply-buffer timings of `client_model` (inferred, not timed).
- The RDB layout of the would-be dump: generic encodings (types 0, 1, 2 and 4); a real server
  writes compact encodings.
- The `illustrative-*` fixtures (marked UNVERIFIED) used by the older tests.

## Known gaps

Differences from the reference that remain, each one a choice not to act or a modelling limit:

- **No replication.** `PSYNC`/`SYNC` get the persona's reply, not a `FULLRESYNC` and an RDB
  stream (the reference forks and saves); `redis-cli --rdb` stops at `SYNC` against the decoy.
- **State is per connection or per principal, not server-wide.** `SLAVEOF`/`REPLICAOF` and
  `CONFIG SET` last for the connection that sent them (a second connection still sees
  `ROLE master`); `MONITOR` shows only the monitoring connection's own commands, never another
  session's (which would leak one attacker's commands to another); `PUBLISH` reaches only the
  publishing connection's own subscriptions; `ACL LOG` stays empty.
- **`MEMORY USAGE`** is answered only for the seeded keys (recorded); keys an attacker creates
  get the `miss`, so `redis-cli --memkeys` stops on them.
- **`BGREWRITEAOF` right after `BGSAVE`** answers "started"; the reference answers "scheduled"
  while its save child runs.
- **Throughput.** Under `redis-benchmark` the decoy answers LPUSH and LRANGE_100 at about half
  the reference's rate (other tests within 15 %).
- **No ACL users.** `ACL SETUSER`/`DELUSER` are recorded and answered from recordings; a user
  created that way cannot log in.
- **No `maxmemory` enforcement**, no per-parameter type check on `CONFIG SET` (the persona has
  no types), `CONFIG SET` is per session.
- **Counters that only real persistence moves** (`rdb_saves`, `rdb_last_save_time`/`LASTSAVE`,
  forks, replication offsets) stay at the captured values after `SAVE`/`BGSAVE`.
- **`LOLWUT`** returns one recorded rendering; the reference draws new art per call.
- **`used_memory_peak_time`** follows the decoy's own start, as the reference's follows its own.
- Inside `EXEC`, `CLIENT INFO` lacks the reference's `obl`, transaction memory and `tot-cmds`
  accounting.
- `CONFIG GET` with several names or a pattern answers in `CONFIG GET *` order; the reference
  uses a per-call hash order, so no fixed order matches it.
- Not implemented: sorted sets, streams, bitmaps, HyperLogLog, geo, blocking commands,
  `OBJECT`/`MEMORY`/`CLUSTER` semantics (recorded replies or the miss), client-side caching,
  AOF content, TLS (a front end can wrap `io`). `WATCH` never aborts a transaction.
