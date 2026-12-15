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
resp::{Value, parse_request, parse_value, Limits, ProtoError}        // standalone codec
rdb::{write, crc64, RdbHeader}
```

## Flow

The engine handles each connection in this order:

1. If the persona has `server.protected_mode` and the client is not on loopback, it sends the persona's refusal and closes the connection or keeps it open.
2. A read loop runs with a 16 KiB read buffer. It enforces the persona's query-buffer, input-byte and command-count bounds, an idle timeout (subscribers and `MONITOR` clients are exempt), the session deadline, write timeouts and the shutdown signal.
3. Every complete request in the buffer is answered, and the replies are flushed as one batch. A request is *pipelined* when it arrived in the same read as another request.
4. Each request is dispatched in this order:
   1. `protocol.close_commands`: closes the connection silently.
   2. Monitor mode: only `QUIT` and `RESET` are answered.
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
| Keys | DEL, UNLINK, EXISTS, TYPE, KEYS, SCAN (MATCH, COUNT, TYPE; the cursor is an index into the sorted key list), RANDOMKEY, DBSIZE, FLUSHDB, FLUSHALL, RENAME, RENAMENX |
| Expiry | EXPIRE, PEXPIRE, EXPIREAT, PEXPIREAT (NX, XX, GT, LT), TTL, PTTL, PERSIST |
| Hashes | HSET, HMSET, HSETNX, HGET, HMGET, HGETALL, HDEL, HEXISTS, HKEYS, HVALS, HLEN, HINCRBY |
| Lists | LPUSH, RPUSH, LPOP and RPOP (with count), LRANGE, LLEN, LINDEX |
| Sets | SADD, SREM, SMEMBERS, SISMEMBER, SCARD |
| Server | INFO, COMMAND (no arguments, COUNT, INFO, LIST), CONFIG (GET, SET, RESETSTAT, REWRITE), CLIENT (ID, GETNAME, SETNAME, SETINFO, INFO, LIST, KILL), TIME, LASTSAVE, ROLE |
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
- **`MONITOR`.** Sets the client in monitor mode, which receives nothing; the persona decides the reply.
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
| `protocol` | `max_proto` (2 or 3), `hello` (ordered `[name, reply]`), `noproto`, `inline`, `pubsub_allowed`, `close_commands` (optional), `verbatim_resp3` |
| `auth` | `required`, `users`, `default_user`, `allowed_unauthenticated`, `noauth`, `wrongpass`, `not_configured`, `ok`, `hello_noauth`, `noauth_before_lookup` (optional), `failure_delay` (optional) |
| `errors` | `args_format` (`{item, max_items, max_len}`, renders `{args}`), every error reply, and `protocol.*` (malformed input; the connection closes after these; `query_buffer_exceeded` is optional) |
| `commands` | `{name, arity, flags, first_key, last_key, step, acl_categories?, subcommands?: [{name, arity}]}` |
| `command_info` | `{acl_categories, extended}`: the shape of `COMMAND` entries |
| `renamed` | `[{from, to}]`; an empty `to` disables the command |
| `config` | `[{name, value, settable}]`. `CONFIG GET` does case-insensitive glob matching; `CONFIG SET` is per session |
| `info` | `header`, `sections` (`{name, lines, keyspace}`), `default_sections`, `keyspace_line` |
| `dynamics` | Base values behind the moving placeholders: uptime, clients, memory per key, commands, connections |
| `replies` | `pong`, `pubsub_ping`, `ok`, `queued`, `reset`, `save`, `bgsave`, `bgrewriteaof`, `replicaof`, `replicaof_no_one`, `module_load`, `module_list`, `debug`, `debug_default`, `shutdown` (absent: close silently; error: stay open), `monitor`, `role`, `client_info`, `lastsave` |
| `recorded` | `[{command, args?, script_sha?, reply}]` |
| `miss` | Reply to a known command with no answer |
| `persistence` | `rdb_version` (four digits), `aux`, `checksum`, `existing_dirs` (optional) |
| `limits` | Bulk, multibulk and inline sizes; query buffer; output buffer; input bytes; commands; recorded-argument size and count; MULTI queue; subscriptions; persistence bytes; scripts |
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
  - `Arg`s: text or hex up to `max_recorded_arg`, and a SHA-256 when the argument is longer;
  - `argc`, `inline`, `pipelined`, `db`, `authenticated` and the outcome.
- **Abuse:** `Persistence`, `ConfigSet`, `ReplicationRequest`, `ModuleLoad`, `Script`, `Admin`, `Monitor`, `Subscribe`, `Publish`.
- **Misses and errors:** `Miss`, `ProtocolError` (with the first 64 bytes of the offending input), `Anomaly`.

`RedisSummary` counts commands, inline and pipelined commands, misses, errors, abuse events, bytes and the peak buffered input.

## Verified and assumed

**Verified against real software** (in `tests/interop_*`):

- **The `redis` crate, version 1.8.5.** It connects in RESP2 and RESP3, authenticates, and runs GET/SET, INCR, hashes, lists, an atomic pipeline (MULTI/EXEC) and SCAN iteration. Its `Script` EVALSHA → NOSCRIPT → EVAL fallback works, and `INFO` parses. A wrong password gives a WRONGPASS error.
- **The official image (`redis:8-alpine`, Redis 8.12.2), in Docker.**
  - `redis-cli` works in RESP2 and RESP3 against the engine.
  - `redis-check-rdb` accepts the would-be file: aux fields, several databases, expiries, integer-encoded strings, list, set and hash types, and the CRC-64 ("Checksum OK").

**Assumed and not verified.** These are engine conventions, written from general protocol knowledge:

- **Every persona value.** The fixtures are illustrative, invented, and marked UNVERIFIED.
- **Reply shapes of specific commands:**
  - the element order and set/array choices in `COMMAND` entries;
  - nulls for unknown names in `COMMAND INFO`;
  - the `SCAN` cursor semantics (an index into sorted keys);
  - `KEYS` order (sorted);
  - `INFO` section separators (`\r\n` between sections);
  - `CLIENT LIST` and `CLIENT INFO` ending with `\n`;
  - `used_memory_human` formatting;
  - `TTL` rounding;
  - `LPOP` with a count on a missing key returning a null array.
- **Behaviours:**
  - monitor clients receive nothing and only QUIT and RESET are answered;
  - subscribers are exempt from the idle timeout;
  - `SHUTDOWN` saves unless `NOSAVE`;
  - protected mode replies on connect;
  - `AUTH user pass` when no password is configured follows the policy's verdict.
- **The RDB layout.** It uses generic encodings (types 0, 1, 2 and 4, no listpack or LZF). A real server writes compact encodings, so byte-for-byte equality with a real dump is not claimed.

## Known gaps

- Not implemented:
  - sorted sets, streams, bitmaps, HyperLogLog, geo, blocking commands, `OBJECT`/`MEMORY`/`ACL`/`CLUSTER` semantics. These are answered by recorded replies or the miss.
  - `CLIENT TRACKING` and other RESP3 client-side caching.
  - AOF content for `BGREWRITEAOF`.
  - TLS: a front end can wrap `io`.
- `WATCH` is accepted but never aborts a transaction.
- `CLIENT KILL` and `CLIENT PAUSE` have no effect beyond events and the persona reply.
- After `REPLICAOF`, `ROLE` and `INFO replication` stay at the persona's fixed values.
- The `HELLO` reply has no per-field placeholders beyond those listed in `template::KNOWN`.
- There is no persona captured from a real server yet: deriving one from a reference capture is the next step.
