# rsh-proto-redis

A persona-driven Redis server engine for RSHoney decoys. It speaks RESP2, RESP3 and inline
commands. It answers from a persona, a bounded per-principal keyspace and a bounded
server-wide state per scope, and records everything. It never binds, listens, executes, opens
a file or connects anywhere.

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
    /// A credential event: `false` when it could not be kept, and the engine then cuts its
    /// password from nothing. Default: `on_event`, kept.
    fn on_credential(&self, conn: &ConnInfo, event: &RedisEvent) -> bool;
    /// Awaited before the next message, within a bound: a caller whose queue is full slows
    /// the client here instead of dropping credentials. Default: at once.
    fn wait_for_room(&self) -> BoxFuture<'_, ()>;
    fn auth_policy(&self) -> &dyn rsh_base::AuthPolicy;          // service name "redis"
    fn store(&self) -> &keyspace::Store;                          // shared by all connections of a decoy
    fn persistence_sink(&self) -> &dyn PersistenceSink;
    fn principal_key(&self, conn: &ConnInfo, principal: Option<&str>) -> String; // default: principal or peer IP
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;
    fn shared_state(&self) -> &dyn state::SharedState { self.store().shared_state() }   // default
    fn state_scope(&self, conn: &ConnInfo, principal: Option<&str>) -> String {          // default:
        self.principal_key(conn, principal)                                             // one per overlay
    }
}
pub trait state::SharedState: Send + Sync + 'static {
    fn update(&self, scope: &str, f: &mut dyn FnMut(&mut ServerState));
    fn snapshot(&self, scope: &str) -> ServerState;                                   // default: via update
    fn propagate(&self, scope: &str, item: FeedItem) {}                                // replication stream
    fn subscribe(&self, scope: &str) -> Option<broadcast::Receiver<FeedItem>> { None }
}
state::MemoryState::new(max_scopes, feed_capacity)   // Store::shared_state() is one (max_principals scopes)
state::{ServerState, AclUser, AclSelector, AclLogEntry, FeedItem}  // #[non_exhaustive]
pub trait PersistenceSink { fn open(&self, meta: &PersistMeta) -> Box<dyn PersistWriter>; }
pub trait PersistWriter: Send { fn write(&mut self, chunk: &[u8]); fn finish(self: Box<Self>, o: &PersistOutcome); }

RedisPersona::from_yaml(&str) -> Result<RedisPersona, PersonaError>   // parse + validate
keyspace::Store::from_yaml(seed, StoreLimits, now) / Store::new / Store::empty
RedisServices::new(Arc<Store>).with_observer(..).with_auth_policy(..).with_sink(..).with_shutdown(token)
    .with_shared_state(Arc<dyn SharedState>)
MemorySink, DiscardSink, EventLog, NullObserver
resp::{Value, parse_request, parse_request_with, WireDialect, parse_value, Limits, ProtoError}
rdb::{write, write_encoded, Encoding, CompactLimits, lzf_compress, crc64, RdbHeader}
keyspace::View::{peek, update}                     // in-place access without copying a value
keyspace::View::export(db, key, max_bytes) -> Result<Option<CollectionEntry>, TooLarge>
keyspace::View::import(db, key, CollectionEntry) -> Result<(), ImportError>
                                                   // sorted sets and streams, beside `Data`
keyspace::{Collection, StreamData, StreamId}       // what a caller saves of them, exactly
REDACTED, Arg::redacted(len)                       // secrets withheld from events
keyspace::{Stats, CommandStat}, Store::stats()     // command and error statistics of a decoy
DataTypes and its blocks (SortedSetSpec, StreamSpec, BitmapSpec, BitfieldSpec, HllSpec, ListSpec,
    BlockingSpec, ObjectSpec, MemoryModel, EncodingNames, WatchSpec, ReadonlySpec, SetSpec,
    KeyCommandSpec, HashCommandSpec)                // persona.data_types
Outcome::Blocked                                    // a command left waiting for a key
```

A captured persona of Redis 8.12.2 (official image) lives in
`tests/fixtures/captured-redis-8.12.2/` with its `PROVENANCE.md`; `examples/lab_candidate.rs`
serves it for the Golden Lab.

## Flow

The engine handles each connection in this order:

1. If the persona has `server.protected_mode` and the client is not on loopback, it sends the persona's refusal and closes the connection or keeps it open.
2. A read loop runs with a 16 KiB read buffer. It enforces the persona's query-buffer, input-byte and command-count bounds, an idle timeout (subscribers, `MONITOR` clients and attached replicas are exempt), the session deadline, write timeouts and the shutdown signal. On an attached replica the loop also writes the replication stream while it waits.
3. Every complete request in the buffer is answered, and the replies are flushed as one batch. A request is *pipelined* when it arrived in the same read as another request. At most `limits.max_pipeline` requests (default 1024) are answered per batch; the engine then writes what it has and yields before going on, so a deep pipeline cannot hold a worker.
4. Each request is dispatched in this order:
   1. `protocol.close_commands`: closes the connection silently.
   2. Monitor mode: commands with a `readonly`, `write` or `may_replicate` flag get `errors.monitor_keyspace` (when the persona has `replies.monitor_feed`); others are answered. A monitor client receives a `monitor_feed` line for each of its own commands, as the reference feeds a monitor its own commands; other sessions' commands are never shown.
   3. NOAUTH, when `auth.noauth_before_lookup` is set.
   4. Rename lookup and unknown command.
   5. Arity.
   6. Subcommand existence and arity.
   7. NOAUTH, by default.
   8. ACL permissions of the connection's user (with `acl.denied`).
   9. The RESP2 subscriber restriction.
   10. `maxmemory`: commands flagged `denyoom` get `errors.oom` while the used memory exceeds a non-zero `maxmemory` (with `persona.maxmemory`).
   11. The `MULTI` queue.
   12. Execution: commands the scope's state answers (`REPLCONF`, `PSYNC`, `SYNC` with `persona.replication`; `ACL` SETUSER, DELUSER, USERS, LIST, GETUSER, WHOAMI and LOG with `persona.acl`); then an exact-argument recorded reply; then the implemented command; then a recorded reply for any arguments; then the persona's `miss`. A successful command flagged `write` counts as a change since the last save and, with `replication.propagate`, reaches the scope's replicas.
   13. After a `PSYNC`/`SYNC`, the rest of the input waits: the payload is sent (`$<len>` and the RDB, or `$EOF:<mark>`, the RDB and the mark for a replica that announced `REPLCONF capa eof`), then the connection becomes a replica link (periodic `ping`, propagated writes) unless it announced `REPLCONF rdb-only 1`.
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
| With `data_types` (each block optional; without it the commands get recordings or the miss) | **strings and keys:** SETRANGE, GETRANGE, SUBSTR, COPY, TOUCH, EXPIRETIME, PEXPIRETIME, GETEX. **sets:** SPOP, SRANDMEMBER, SINTER, SUNION, SDIFF and STORE forms, SINTERCARD, SMISMEMBER, SMOVE. **hashes:** HSCAN, SSCAN, HRANDFIELD, HSTRLEN. **lists:** LINSERT, LPOS, LSET, LREM, LTRIM, LMOVE, RPOPLPUSH, LMPOP, LPUSHX, RPUSHX. **sorted sets:** ZADD (all flags), ZINCRBY, ZSCORE, ZMSCORE, ZCARD, ZRANK, ZREVRANK, ZRANGE and the older range commands, ZCOUNT, ZLEXCOUNT, ZREM, ZREMRANGEBY*, ZPOPMIN, ZPOPMAX, ZMPOP, ZSCAN. **streams:** XADD, XLEN, XRANGE, XREVRANGE, XREAD, XDEL, XTRIM. **bitmaps:** SETBIT, GETBIT, BITCOUNT, BITPOS, BITOP, BITFIELD, BITFIELD_RO. **HyperLogLog:** PFADD, PFCOUNT, PFMERGE (the server's sparse and dense bytes). **blocking:** BLPOP, BRPOP, BLMOVE, BRPOPLPUSH, BLMPOP, BZPOPMIN, BZPOPMAX, BZMPOP, XREAD BLOCK. **other:** OBJECT, MEMORY USAGE, WATCH aborting EXEC, READONLY while a replica, WAIT |
| With the matching block or captured persona | **stream consumer groups:** XGROUP, XREADGROUP (COUNT, BLOCK, NOACK, CLAIM), XACK, XPENDING, XCLAIM, XAUTOCLAIM, XACKDEL, XDELEX, XSETID, XINFO. **hash field expiry:** HEXPIRE, HPEXPIRE, HEXPIREAT, HPEXPIREAT, HTTL, HPTTL, HEXPIRETIME, HPEXPIRETIME, HPERSIST, HSETEX, HGETEX, HGETDEL. **geo:** GEOADD, GEOPOS, GEODIST, GEOHASH, GEOSEARCH, GEOSEARCHSTORE, GEORADIUS, GEORADIUSBYMEMBER and their `_RO` forms. **payloads:** DUMP and RESTORE of every type with the reference's RDB bytes. **digests:** DIGEST, SET IFDEQ/IFDNE, DELEX. **other:** SLOWLOG (GET, LEN, RESET), MEMORY USAGE, OBJECT FREQ under an LFU policy, LOLWUT, CLUSTER on a server without cluster support, ACL enforcement |
| With `data_types.core` | WAIT, WAITAOF (they block for the timeout, at most `limits.max_wait_ms`), SWAPDB, MSETNX, MSETEX, INCRBYFLOAT, HINCRBYFLOAT, DELEX, SET with IFEQ/IFNE, LCS, SORT and SORT_RO (with BY and GET patterns), ZUNION, ZINTER, ZDIFF and STORE forms, ZINTERCARD, ZRANGESTORE, ZRANDMEMBER, PUBSUB, CLIENT PAUSE/UNPAUSE/UNBLOCK/NO-EVICT/NO-TOUCH/TRACKING/CACHING/TRACKINGINFO/GETREDIR, ACL GENPASS/CAT/DRYRUN, COMMAND GETKEYS/GETKEYSANDFLAGS, FUNCTION LOAD/LIST/DELETE/FLUSH/STATS/KILL/RESTORE, FCALL, EVAL, EVALSHA and SCRIPT LOAD (see "Scripts" below; without `data_types.lua` only one constant or one command). MIGRATE answers what the server answers, without doing anything. |
| Server | INFO (sections, `commandstats`, `errorstats`, `latencystats`, `keysizes`, module sections), COMMAND (no arguments, COUNT, INFO, DOCS, LIST from `command_table`), CONFIG (GET, SET with per-parameter kinds, RESETSTAT, REWRITE), CLIENT (ID, GETNAME, SETNAME, SETINFO, INFO, LIST, KILL with the old and filter forms), TIME, LASTSAVE, ROLE |
| Replication | REPLCONF, PSYNC, SYNC (full resynchronisation, disk-based or diskless, then the stream) |
| ACL | SETUSER (on, off, nopass, resetpass, `>`, `<`, `#`, `!`, `~`, `%R~`, `&`, `+`, `-`, allkeys, resetkeys, allchannels, resetchannels, allcommands, nocommands, reset, sanitize-payload), DELUSER, USERS, LIST, GETUSER, WHOAMI, LOG (count, RESET); users created there log in |
| Abuse paths | SAVE, BGSAVE, SHUTDOWN, BGREWRITEAOF, REPLICAOF and SLAVEOF, MODULE (LOAD, LOADEX, LIST), EVAL, EVALSHA, FCALL and their `_RO` forms, SCRIPT (LOAD, EXISTS, FLUSH), FUNCTION LOAD, DEBUG, MONITOR |
| Pub/sub | (P\|S)SUBSCRIBE, (P\|S)UNSUBSCRIBE, PUBLISH, SPUBLISH |
| Transactions | MULTI, EXEC, DISCARD, WATCH, UNWATCH |
| Recorded or miss only | Any other command in the table is answered from a recorded reply or with the miss. MIGRATE, SWAPDB, FAILOVER and CLUSTER (and SYNC, PSYNC, ACL without their persona sections) raise an `Admin` event. |

### Scripts

With `data_types.lua`, scripts run in a Lua 5.1 subset written for this crate (`src/lua/`): no
C code, no host access. It has the reference's lexer and parser errors, locals, closures,
every loop and `if`; the library functions listed below; `redis` (`call`, `pcall`,
`error_reply`, `status_reply`, `sha1hex`, `log`, `setresp`, `register_function`,
`acl_check_cmd`); and the replies and error texts of running scripts. A script's commands run
on the attacker's view of the keyspace only, and a blocking command returns at once.

Library functions: the basic ones (`assert`, `error`, `pcall`, `xpcall`, `ipairs`, `pairs`,
`next`, `select`, `type`, `tostring`, `tonumber`, `unpack`, `rawequal`, `rawget`, `rawset`,
`setmetatable`, `getmetatable`); `string` (but `dump`); `table`; `math`; `cjson` (`encode`,
`decode`, `null`); `cmsgpack`; `struct`; `bit`. Metatables know `__index`, `__newindex`,
`__call`, `__tostring` and `__metatable`. A table a script makes is walked in the reference's
order, and so are the sandbox's own (`_G` of an `EVAL` and the libraries: `lua.walk_order`);
`math.random` has the reference's generator, one state for every script of a scope. A bad
argument names the function as the call site did, as Lua 5.1 does.

`SCRIPT LOAD` and `EVAL` fill one script cache for each scope (every connection of the scope
sees it, `SCRIPT FLUSH` empties it), bounded by `limits.max_scripts` and
`limits.max_script_cache_bytes`; the oldest go first.

A miss, not an answer: `coroutine`, `loadstring`, `load`, `gcinfo`, `string.dump`,
`collectgarbage` with `count`, `setpause` or `setstepmul`, `getmetatable(_G)`, the
configuration functions of `cjson` and `cjson.new`, the metamethods other than the five above
(`__add` and the other operators, `__eq`, `__lt`, `__le`, `__len`, `__concat`), `next` of a
table from a key it does not hold, `string.format` with `#` and `%g`, RESP3 replies after
`setresp(3)`, NaN and some infinity conversions, `PFSELFTEST` and the admin commands.
`cjson.decode` reads `nan` as the reference does but its `tostring` differs. A library's local
variables do not live from one `FCALL` to the next: each call loads the library again.

Bounds: 64 KiB of source, `limits.max_script_steps` (200 000) statements and expressions,
with library calls charged by the bytes they work on, `limits.max_script_memory` (1 MiB),
`limits.max_script_ms` (250) of wall clock, 1 000 commands, and an 8 MiB thread of its own.
Nesting is bounded so that no script, however it calls itself (directly, through `pcall` or
`table.sort`, or through a metamethod), can exhaust that thread's stack: blocks, expressions
and calls count towards 600, a library function three times, and at most 200 calls of the
script's own functions are open. A recursion as `return f(n-1)` reaches about 190 levels, one
with arithmetic or concatenation around the call about 148, a call inside `if … else` or
parentheses about 120, one through `pcall`, `table.sort` or `__tostring` about 95 (the
reference answered a plain recursion of
19 000 levels and one of 199 through `pcall`, and answers "stack overflow" errors past its
limits where the engine misses). No more scripts run at once than half of
the processors; on a multi-threaded runtime a running script hands the worker's other tasks
over first (`block_in_place`, so connections must not be served from inside a `LocalSet`).
What goes over a bound is a miss, and writes a script made before it was cut off stay.

### ACL enforcement

With `acl.denied`, a command is refused when the connection's user may not run it: command,
category, subcommand and first-argument rules, key patterns, channel patterns and selectors,
at dispatch, at `EXEC` (with its own texts), in scripts, in `redis.acl_check_cmd` and when a
blocked command is served. A key needs read permission (`%R~`) only where the command reads or
returns what it holds, write permission (`%W~`) only where it adds, changes or removes; a
command that only asks about a key takes either. Refusals are listed by `ACL LOG` (with
`acl.log.denied`). A connection whose user is deleted, or whose channel permissions are
revoked while it is subscribed, is closed when it next sends something.

### Abuse paths: never carried out

The engine records each of these in full and does none of them.

- **`CONFIG SET dir/dbfilename` followed by `SAVE`, `BGSAVE` or `SHUTDOWN`.**
  - Settings live in the scope's server-wide state (by default one per principal key, so one attacker never sees another's).
  - `dir` is checked against the optional virtual `persistence.existing_dirs`.
  - The would-be file is the attacker's view, serialised as an RDB-style dump. It is streamed to the `PersistenceSink`, capped at `limits.max_persist_bytes`.
  - The `Persistence` event carries the path, size and SHA-256 of the whole content. Nothing touches the host.
- **`REPLICAOF host port`.** The engine raises a `ReplicationRequest` event (an indicator for the fetch-proxy path) and never connects; the scope's `ROLE` then shows the replica role.
- **`PSYNC`/`SYNC`, `redis-cli --rdb`.** The payload is the connection's own view of the keyspace (seed plus its overlay), bounded by `replication.max_payload_bytes`; a `ReplicaSync` anomaly carries its size, key count and SHA-256.
- **`MODULE LOAD path`.** The engine records the path and arguments in a `ModuleLoad` event. Nothing is loaded.
- **`EVAL`, `EVALSHA`, `FCALL` and `SCRIPT LOAD`.**
  - The engine computes the script's SHA-1 and records keys and arguments in a `Script` event.
  - A `recorded` entry with `script_sha` answers an `EVAL` of that script (and an `EVALSHA` once the script is in the cache). Otherwise, with `data_types.lua`, the script is compiled and run by the engine's own interpreter (see below); without it, only one `return` of a constant, of `KEYS`/`ARGV` or of one `redis.call`/`pcall` is answered and the sandbox refusals are reproduced. Anything else is a miss.
  - `EVALSHA` of an unknown digest gets `errors.noscript`.
- **`MIGRATE`.** The target and any `AUTH`/`AUTH2` credentials are recorded. No connection is made: with an existing key the client gets the captured "cannot connect" text (or "cannot read" when it names the decoy itself) after the command's timeout, at most `limits.max_wait_ms`.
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
| `config` | `[{name, value, settable, set_error?, kind?}]`; `kind` is `{memory: {units?, normalize?, saturate?, floor?, range?, percent?, error}}`, `{integer: {min, max, clamp?, error}}`, `{chars: …}`, `{words: {names, none, exclusive?, error}}` or `{choice: {values, error}}` (and others in `ConfigKind`); a parameter may also carry `apply`, `above` and `below` (refusals after the values are read). `CONFIG GET` does case-insensitive glob matching; `CONFIG SET` values live in the scope's state; `config_echo_exact_name` (optional) echoes a single name as sent |
| `info` | `header`, `sections` (`{name, lines, keyspace, module?, module_name?, stats?: commands\|errors\|latency, keysizes?}`), `default_sections`, `keyspace_line` |
| `dynamics` | Base values behind the moving placeholders: uptime, clients, memory per key, commands, connections; optional `base_keyspace_hits`, `base_keyspace_misses`, `base_changes_since_save` |
| `dynamic_values` | Optional: `{name, base, per_second?, per_command?, per_connection?, per_key?, jitter?, scale?, human?, from_start?}`, used as `{dyn.NAME}` |
| `stats` | Optional: line templates and the baseline of `cmdstat_*`, `errorstat_*`, `latency_percentiles_usec_*`; the decoy's own calls and errors are added live (at most `max_error_codes` codes, 128 by default) |
| `client_model` | Optional: query-buffer size, memory terms of `tot-mem`, reply-buffer sizes and timings, `flag_letters`, `mem_subscribed` |
| `keyspace_layout` | Optional: hash-table size, `max_load` and the known keys' buckets, for SCAN and KEYS order |
| `replies` | `pong`, `pubsub_ping`, `ok`, `queued`, `reset`, `save`, `bgsave`, `bgrewriteaof`, `replicaof`, `replicaof_no_one`, `module_load`, `module_list`, `debug`, `debug_default`, `shutdown` (absent: close silently; error: stay open), `monitor`, `role`, `client_info`, `lastsave`; optional `monitor_feed`, `role_replica`, `bgsave_in_progress`, `bgrewriteaof_scheduled` |
| `data_types` | Optional blocks of error texts and models: `sorted_sets`, `streams` (with the consumer group texts), `bitmaps` (with `bitfield`), `hyperloglog`, `lists`, `blocking`, `object` (encoding names and limits, `idle_unavailable`, the memory model with `hashtable`, `btree`, `quicklist_nodes`, `stream`, `string_preallocation_max`), `watch`, `readonly`, `sets`, `key_commands`, `hash_commands` (with `expiry`), `core` (the texts of the core commands above, and `dump`; without it they get recordings or the miss), `geo`, `lua` (globals, libraries and every script error text), `slowlog` (`duration_us` and `command_duration_us` ranges, truncation and redaction), `lolwut` (versions and the outputs to answer with) |
| `recorded` | `[{command, args?, script_sha?, reply}]` |
| `miss` | Reply to a known command with no answer |
| `miss_denyoom` | Optional: the same for a command the table marks `denyoom` (the captured persona: the `maxmemory` refusal, which a real server can give to any such write) |
| `persistence` | `rdb_version` (four digits), `aux`, `checksum`; optional: `existing_dirs`, `compact` (the configuration parameters holding the listpack, intset and quicklist thresholds: compact encodings), `compression` (the parameter whose `yes` LZF-compresses strings over 20 bytes), `bgsave` (how long a background save runs) |
| `replication` | Optional: `replid`, `new_replid?`, `fullresync` (`{replid}`, `{offset}`), `fullresync_delay?`, `payload_delay?`, `diskless?: {delay, mark}`, `keepalive?: {hex, period_ms}`, `aux?` (default `persistence.aux`), `ping?: {command, first, period_ms}`, `replconf?: [{option, reply?}]` (no reply: silent), `propagate?: {select, rewrite?}` (`rewrite`: stream what changed, not the command as sent), `link_commands?`, `replica_line?`, `replica_role?`; `diskless` also `reply_after_delay?`, `stream_after_ack?`; `keepalive` also `immediately?`, `resync?`, `max_payload_bytes?` (64 MiB) |
| `acl` | Optional: `users: [{name, rules}]`, `list_line` (`{name}`, `{acl_rules}`), `rule_order?`, `getuser_fields`, `new_user_rules?`, `bad_rule?`, `rule_errors?` (one reply per kind of refused rule; with it rules are validated and selectors are kept), `denied?: {command, key, channel, exec_command?, exec_key?, exec_channel?, script}` (with it permissions are enforced), `categories?`, `bad_username?`, `list_reset_channels?`, `delete_default?`, `delete_closes?`, `log?: {fields, auth_reason, auth_context, auth_object, group_ms?, group_scan?, default_count?, denied?}`, `max_users?` (64), `max_rules?` (64), `max_log?` (128) |
| `maxmemory` | Optional: `{used, param?}`: the used-memory template and the limit's parameter (`maxmemory`) |
| `limits` | Bulk, multibulk and inline sizes; query buffer; output buffer; input bytes; commands; recorded-argument size and count; MULTI queue; subscriptions; persistence bytes; scripts; `max_pipeline` (optional, default 1024); `max_state_value` (optional, default 4096: longest value kept in server-wide state); `max_blocked_per_key` (optional, default 1024); `max_wait_ms` (optional, default 60000: longest `WAIT`, `WAITAOF` or `MIGRATE` blocks); `max_script_steps` (optional, default 200000), `max_script_memory` (optional, default 1 MiB), `max_script_ms` (optional, default 250: wall clock of one script), `max_script_cache_bytes` (optional, default 128 KiB: script sources kept in one scope), `max_slowlog_bytes` (optional, default 256 KiB: slow log entries of one scope) |
| `timeouts` | `idle_secs` (0: none), `session_secs`, `write_secs` |
| `pacing` | `command` and `miss` delay ranges (optional) |

State placeholders (any template): `{master_replid}`, `{master_repl_offset}`, `{sync_full}`,
`{rdb_saves}`, `{rdb_last_save_time}`, `{rdb_bgsave_in_progress}`,
`{rdb_changes_since_last_save}`, `{aof_rewrite_scheduled}`, `{aof_rewrites}`, `{total_forks}`.

### Seed descriptor

The seed is a YAML descriptor (see `tests/fixtures/illustrative-seed.yaml`):

- `note` and `databases: [{db, keys: [...]}]`.
- Each key is one of `string`, `string_hex`, `hash`, `list` or `set`, with an optional `ttl_secs`. A seed TTL re-arms: the key shows a countdown but never expires.
- `StoreLimits` bounds principals (least recently used evicted), overlay keys and overlay bytes per principal.
- Server-wide state is bounded apart from the keyspace: the script cache (`limits.max_scripts` entries, `limits.max_script_cache_bytes`) and the slow log (`limits.max_slowlog_bytes`, however its `CONFIG` parameters are set; an entry keeps at most 64 arguments of 1 KiB). `Store`'s shared state keeps at most `max_principals` scopes, so the worst case is that many times these figures.
- A write that would exceed the bounds gets `errors.oom` and an `OverlayFull` anomaly.

## Telemetry

Every `RedisEvent` has `seq`, `elapsed_ms` and a typed, serde-serialisable `kind`:

- **Connection:** `SessionStart`, `ProtectedModeRefusal`, `SessionEnd{reason}`.
- **Client identification:** `ClientInfo` (from HELLO protocol and name, `CLIENT SETNAME`, `SETINFO` lib-name and lib-ver).
- **Credentials:** `Credential` (`rsh_base::CapturedCredential` with mechanism `password`, the `PasswordOnly` or `UserPassword` form, `via` and the decision). Logins have `via` `auth` or `hello` and the policy's verdict. Every other password a command line carries is a credential too, always with decision reject (nothing was checked), `via` naming where it was: `ACL SETUSER` rules (also in selectors; `#hash` as a hash), `CONFIG SET requirepass/masterauth/tls-*-key-file-pass`, `MIGRATE` `AUTH`/`AUTH2`, `SENTINEL SET … auth-pass` and `SENTINEL CONFIG SET sentinel-pass`, an `AUTH`/`HELLO` that was not carried out, and any of these wrapped in `ACL DRYRUN`, `COMMAND GETKEYS` or a `redis.call` of an `EVAL`, `SCRIPT LOAD` or `FUNCTION LOAD` script, with a literal or an `ARGV`/`KEYS` argument (`via` shows the wrappers). At most `max_recorded_args` of one command line.
- **Commands:** `Command` for every command, carrying:
  - the name exactly as sent, since casing is fingerprint material;
  - `Arg`s: text or hex up to `max_recorded_arg`, and a SHA-256 when the argument is longer. **only what a `Credential` event reports is cut out, and nothing else**: the secret's own bytes become `[redacted]` (length kept), so the rest of a script or rule stays readable, and a secret past the limit stays where it was sent. A password whose credential `on_credential` did not keep stays too. The credentials of a command other than the login it carries out are reported before it runs; inside an open `MULTI`, every password reported is cut, however many;
  - `argc`, `inline`, `pipelined`, `db`, `authenticated` and the outcome.
- **Abuse:** `Persistence`, `ConfigSet`, `ReplicationRequest`, `ModuleLoad`, `Script`, `Admin`, `Monitor`, `Subscribe`, `Publish`.
- **Misses and errors:** `Miss`, `ProtocolError` (with the first 64 bytes of the offending input), `Anomaly` (`ReplicaSync`, `PayloadLimit`, `ReplicaLagged`, `StateFull` among the kinds).
- **End reasons** include `UserDeleted` (`ACL DELUSER` of the logged-in user, with `acl.delete_closes`) and `PermissionsRevoked` (`ACL SETUSER` took away a subscribed channel, with `acl.denied`).

`RedisSummary` counts commands, inline and pipelined commands, misses, errors, abuse events, bytes and the peak buffered input.

## Verified and assumed

**Verified against Redis 8.12.2** (official image `redis:8.12.2-alpine`, lab reference
`redis-8.12.2`; see `tests/fixtures/captured-redis-8.12.2/PROVENANCE.md`):

- **The captured persona.** Banners, HELLO, the command table and docs, CONFIG (315 parameters,
  which are settable, the refusal texts), every INFO section and its order, statistics, CLIENT
  INFO/LIST and their buffer model, error texts, the keyspace's SCAN and KEYS order, and the
  RDB version were read from the reference's replies (sessions S1 to S5); replication, ACL rule
  checks and selectors, memory units and every `data_types` text and model from S6 to S10.
- **`tests/captured_reference.rs`** (no Docker): 253 probes replayed against the engine and
  compared byte for byte after normalising what varies between repetitions of the reference;
  the ones that differ are listed in the test with their cause. With
  `RSH_REDIS_REFERENCE=host:port` it also replays the restart-stable probes against a live
  reference (not run since 2026-12-16).
- **`tests/captured_types.rs`** (no Docker): the S6 to S10 and S15 transcripts, over 3 000 replies of
  data-type, set, string, key, scan, blocking, `WATCH`, ACL, read-only and memory probes, and
  what a replica receives of each write in them, compared byte for byte (wall-clock
  milliseconds and
  the order of randomly chosen members excepted). The differences are listed in `known()` with
  their cause; a listed one that starts to match fails the test. A property test throws random
  arguments at every one of these commands.
- **S16 to S28** (no Docker; `PROVENANCE.md`): `captured_groups.rs`, `captured_hashes.rs`,
  `captured_dump.rs`, `captured_geo.rs`, `captured_digest.rs`, `captured_arguments.rs`,
  `captured_scripts.rs`, `captured_usage.rs`, `captured_acl.rs`, `captured_cluster.rs` and
  `captured_keys.rs` replay the sessions recorded on an x86_64 server and compare every reply byte for byte, after
  the normalisations each file states (times, client lines, random outputs); the replies that
  differ are listed in the file with their cause.
- **`tests/core_commands.rs`** (no Docker): unblocking, `SWAPDB` waking waiters, `MIGRATE`
  connecting to nothing, passwords in command lines, random arguments to every core command.
- **The lab gate** (`rsh-lab diff` with `lab/corpus/redis`, 5 repetitions), the real clients of
  the reference image, `rsh-lab tools` and nmap `redis-info` were run against both sides on
  2026-12-16, before replication, ACL and the data types were added. Not re-run since.
- **The `redis` crate 1.8.5** (`tests/interop_redis_rs.rs`) and the official image's
  `redis-cli` and `redis-check-rdb` (`tests/interop_docker.rs`, skipped without Docker).

**Assumed and not verified:**

- Engine bounds that are not reference values: the idle timeout (600 s; the reference has none),
  the 4 MiB query buffer, and the other `limits` and `timeouts`.
- Growth of the keyspace hash table past one key per bucket (`keyspace_layout.max_load`).
- The reply-buffer timings of `client_model` (inferred, not timed).
- The RDB layout: with `persistence.compact` the encodings the reference's payload shows
  (quicklist of listpacks, set listpack, intset, hash listpack) and LZF after liblzf's default
  configuration; the bytes were checked against the captured payload by hand (sizes, type
  bytes, the LZF stream of the captured list), not by a test. Quicklist node splitting, intset
  and the hashtable fall-back thresholds follow the parameters' meaning, not observation.
- `ACL LOG` field types, the diskless mark, the ping period.
- Replication streams `XREADGROUP` and `XCLAIM` as sent. A blocked `XREADGROUP … CLAIM` is not
  woken by idle time alone. `radix-tree-nodes` of `XINFO` may differ after deletions.
- Hash field expiry is applied when the key is looked at; an expired field is not replicated as
  `HDEL`. `DUMP` of a hash after `HPERSIST` carries another minimum expiry than the reference's.
- `DUMP` writes hash tables in insertion order; RDB types that only old servers write
  (ziplists, zipmaps) are not loaded.
- The geohash constants and cell walk are the mechanism's, checked with random searches;
  distances use the `libm` crate (musl's routines, as the reference image).
- The bind address list of `CONFIG SET` is the persona's.
- Slow log times are drawn from the persona's ranges, not measured; blocked commands are not
  logged.
- LFU counters use the engine's own random generator.
- Errors inside an ACL selector other than unknown names, syntax and a pattern after `~*`
  (those three were observed).
- Parts of the `MEMORY USAGE` model (see PROVENANCE.md).
- The bounds on the slow log, the script cache and script nesting are the engine's own.
- The `illustrative-*` fixtures (marked UNVERIFIED) used by the older tests.

## Known gaps

Differences from the reference that remain, each one a choice not to act or a modelling limit:

- **Commands answered with the miss** (`miss`, or `miss_denyoom` for writes): an attentive
  client can recognise the decoy by one of them, since the reference answers them. Each raises
  a `Miss` event.
  - `MOVE`; `FAILOVER`; `PFDEBUG`, `PFSELFTEST`; `XNACK`, `XCFGSET`, `XIDMPRECORD`;
    `LATENCY HISTOGRAM` of no name or of a command's name; `MEMORY MALLOC-STATS`;
    `HOTKEYS START` (the other subcommands answer as when nothing is tracked); `HIMPORT`;
    `BACKUP` and `BLESS` beyond their help and refusals.
  - The array commands (`AR…`), set member expiry (`SADDEX`, `SEXPIRE…`, `SPEXPIRE…`, `STTL`,
    `SPTTL`, `SEXPIRETIME`, `SPEXPIRETIME`, `SPERSIST`), `ZMOVE`, `LMOVEM`, `BLMOVEM`,
    `BZMOVE`, `ZMOVEMEMBER`, `SDIFFCARD`, `SUNIONCARD`, `INCREX`, `TRIMSLOTS`, and vector set
    writes (`VADD`, `VSIM`, `VRANGE`).
  - Scripts that use what the interpreter does not reproduce or go over its bounds (the list
    is under "Scripts" above).
  - `BITRANGEINTARRAY`, `VEMB` with `RAW`, and `LCS` of a key that is not a string followed by
    further arguments (these answer a syntax error).
  - In scripts also: `string.format` with `%y`, a lone `%` or `%i` of a huge number,
    `tonumber('1',1)`, a `gsub` replacement table holding `true`, `redis.breakpoint`,
    `redis.debug`, `FUNCTION LOAD REPLACE x y`; `redis.setresp(false)` and `redis.log('a','b')`
    answer another error text. Other replies also differ: `string.format('%c', 0)` gives one
    byte (the reference none), `%s` is not cut at a NUL, `tonumber` of a negative number with a
    base gives nil, and a `redis.pcall` error packed with `cmsgpack` lacks a field. In a review,
    46 to 61 of 4,000 random programs got another reply and 7 to 14 were misses.
  - `ACL` rules the engine cannot decide, `LCS` of strings whose lengths multiply to more than
    4 M, float increments beyond 1.7e21, `SORT` patterns over more than 65 536 lookups,
    `LOLWUT` drawings of another size than the default one.
- **Core commands that differ.** `PUBSUB` shows only the connection's own subscriptions, and
  `CLIENT LIST`/`KILL` only its own line, as `PUBLISH` reaches only itself. `CLIENT PAUSE`
  pauses nobody. `CLIENT TRACKING` is accepted and no invalidation is ever sent.
  `CLIENT KILL` ignores the values of `TYPE` and `MAXAGE`, so with `SKIPME no` it closes the
  caller although the caller does not match.
- **`WATCH` on streams and lists.** Any change of a consumer group (`XACK`, `XGROUP …`,
  `XREADGROUP`, `XCLAIM`, `XAUTOCLAIM`) counts as a change of the stream, so `EXEC` aborts
  where the reference runs it; a blocked `XREADGROUP` whose consumer is deleted brings the
  consumer back. An `LTRIM` that removes nothing aborts `EXEC` on the reference, not here.
- **`ACL LOG` of failed logins** always has the object `AUTH` and the context `toplevel`; the
  reference keeps the command as sent (`auth`, `HELLO`) and `multi`, so it holds more entries.
- **Replica feed.** Some commands reach an attached replica in another form (`HGETDEL`,
  `SET … IFEQ`, `XAUTOCLAIM`, a script's writes without `MULTI`/`EXEC` around them; 18 of 102
  commands compared in a review).
- **Argument texts.** `CLIENT TRACKING` accepts overlapping prefixes, `CONFIG SET
  tls-expected-peer-name` is accepted, and `MIGRATE` to a closed port names another stage of
  the failure.
- **`MEMORY STATS`** has the reference's fields; the figures of the process are the persona's,
  and the tables of a database follow x86_64 sizes. A database whose keys were all deleted
  loses its entry, which the server keeps. `MEMORY DOCTOR` answers as for an empty instance.
- **Saved state.** A caller that saves a scope's server-wide state saves its script cache with
  it (the slow log is kept in memory only): a caller that limits the size of what it saves
  must allow for `limits.max_script_cache_bytes`, in base64. `INFO`'s
  `number_of_cached_scripts` stays at its captured value.
- **`MEMORY USAGE`** follows a model. A sorted set held in a tree is computed for members added
  one by one in score order: exact for a tree of one leaf but at about one count in a hundred,
  and for larger trees of members of one length; other histories leave a real tree emptier or
  fuller (some per cent). A hash table that the reference is still growing counts both tables
  there (just past 7, 14, 28 … members of a set, or after a large `HSET`). Streams with several
  nodes, groups and pending entries, and HyperLogLogs after several `PFADD`, are
  approximations.
- **`DUMP`** is the reference's byte for byte for what was built by one command after another at
  the end of a key, with these limits: a large set comes in another order (the reference's hash
  table is seeded at random); a stream that had entries deleted keeps them as tombstones on
  the reference and not here; a list built with `LPUSH`, `LSET`, `LINSERT` or `LTRIM`, or by
  one command that passed the node size at once, can split into nodes elsewhere; a list that
  shrank again reads as a listpack where the reference keeps a quicklist.
- **`LOLWUT`** answers one of the outputs recorded from the reference (32 of the default
  version, 4 and 2 of versions 5 and 6); a client that collects enough sees them repeat.
- **ACL.** A connection that only listens is closed (user deleted, channel revoked) when it
  next sends something, not at once; a `SORT` with `BY`/`GET` patterns is not checked for
  read access to all keys; `ACL DRYRUN` of a selector decides by the same rules and is not
  captured for every mix.
- **Blocked clients** are served first come, first served per key, as the reference does; at
  most `limits.max_blocked_per_key` wait on one key (the next ones wait out their timeout,
  with a `BlockedQueueFull` anomaly). A script's blocking command returns at once.
- **Encodings** follow what a key holds now: a hash or set that grew past a limit and shrank
  again reads as compact, where a real server keeps the larger encoding.
- **Orders** that the reference takes from a randomly seeded hash table (`SCAN` of created
  keys, large sets, `COMMAND LIST FILTERBY`) are fixed here.
- **Persistence.** Streams are not written to the RDB. A caller that keeps keys between
  runs reads them with `View::get` and `View::export`; `export` keeps a stream's consumer
  groups by name and last delivered identifier, not their consumers or pending entries. Hash
  field expiry is beside the hash: save it with `View::field_expiries` and restore it with
  `View::set_field_expiries`.
- **Replication.** Only full resynchronisations (no partial `PSYNC <id> <offset>`
  continuation, no backlog). The attached replicas listed by `INFO` and `ROLE` are kept in
  memory only. A replica is disconnected when it sends a command the persona does not allow on
  the link.
- **Server-wide state is per scope** (by default per principal key, the farm's actor): one
  attacker's `CONFIG SET`, `REPLICAOF`, ACL users and counters are invisible to another, as
  `MONITOR` (own commands only) and `PUBLISH` (own subscriptions only) are. A caller wanting one
  state for everybody returns a constant `state_scope`.
- **`maxmemory`** refuses `denyoom` commands only; no eviction policy.
- **Counters**: `rdb_changes_since_last_save` counts write commands, not changed keys; fork,
  copy-on-write and backlog figures stay at their captured values.
- **`used_memory_peak_time`** follows the decoy's own start, as the reference's follows its own.
- Inside `EXEC`, `CLIENT INFO` lacks the reference's `obl`, transaction memory and `tot-cmds`
  accounting.
- `CONFIG GET` with several names or a pattern answers in `CONFIG GET *` order; the reference
  uses a per-call hash order, so no fixed order matches it.
- No AOF content and no TLS (a front end can wrap `io`).
