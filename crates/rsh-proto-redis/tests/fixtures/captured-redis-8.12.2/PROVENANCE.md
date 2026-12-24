# Provenance: captured Redis 8.12.2 persona

Every attacker-observable value in `persona.yaml`, `seed.yaml` and `responses.yaml` was read
from the replies of a real server. This file says which server, when, with which commands, and
where each persona field comes from. The few values that are not observations are listed at
the end, with the reason.

## Reference

| | |
|---|---|
| Lab reference | `redis-8.12.2`, variant A (`lab/refs/redis-8.12.2/`, target `lab/refs/redis-8.12.2/a/target.yaml`) |
| Product | Redis 8.12.2, official image, default command (no configuration file, no password) |
| Image | `redis:8.12.2-alpine@sha256:7c001f908c1ff6b7cb87fabf75dce17abea4de0f4a4a1e26d94a43a7c2a4ddb2` |
| Modules | S1 to S10: the image's (timeseries 81200, bf 81200, vectorset 1, search 81201, ReJSON 81200). The persona describes the image **without** them since S11: vectorset only |
| Lab network | server `10.231.12.10:6379` (host name `nwt-cache01`), every client seen as the socat gateway `10.231.12.2`, published on `127.0.0.1:18170` |
| Seed | the six keys of `lab/refs/redis-8.12.2/compose.yaml` (fictional Northwind Trading data) |
| Host of the lab | Docker Desktop, arm64 (`os:Linux 7.0.14-linuxkit aarch64`, see "Lab artefacts" below) |

## Sessions

Each session is one start of the reference (`lab/up.sh redis-8.12.2`) followed by
`lab/down.sh redis-8.12.2`. Hash-table orders (keyspace, CONFIG results, module lists) are
seeded per start, so the persona's orders all come from session S1.

| Session | Started (UTC) | What was recorded |
|---|---|---|
| S1 | 2026-12-16T06:18:51Z | the `session` group of `probes.yaml` (3 repetitions each, checked stable after normalisation), then the lab corpus capture at 06:23:41Z (5 repetitions, 425 runs) |
| S2 | 2026-12-16T06:40:15Z | the `mutating` group of `probes.yaml`, once, in file order |
| S3 | 2026-12-16T06:44:54Z | `surveys.py s3`: CONFIG SET classification of all 315 parameters, extra error texts |
| S4 | 2026-12-16T10:35:33Z | `surveys.py s4`: client flag letters, key-size units, table growth, OOM and NOAUTH texts; then the real-client and nmap runs of the gate |
| S5 | 2026-12-16T11:08:29Z | `surveys.py s5`: READONLY, READWRITE, REPLCONF, MEMORY USAGE of the seeded keys, ACL LOG, ACL DRYRUN, COMMAND GETKEYS (what `redis-cli --bigkeys`, `--memkeys` and `--rdb` send first) |

## Commands

From the repository root, for each session:

```sh
lab/up.sh redis-8.12.2

# S1
(cd crates/rsh-proto-redis && RSH_REDIS_REFERENCE=127.0.0.1:18170 RSH_REDIS_RECORD=session \
  RSH_REDIS_RECORD_OUT=$PWD/../../lab/out/rsh-proto-redis/s1.json \
  cargo test --test captured_reference record -- --nocapture)
lab/out/bin/rsh-lab capture --corpus lab/corpus/redis --target lab/refs/redis-8.12.2/a/target.yaml \
  --reps 5 --note "rsh-proto-redis gate, session 1" --out lab/out/rsh-proto-redis/captures
lab/out/bin/rsh-lab analyze lab/out/rsh-proto-redis/captures/redis-8.12.2-A-immediate-20261216T062341Z-ff20 \
  --out lab/out/rsh-proto-redis/s1-analysis.json --report lab/out/rsh-proto-redis/s1-analysis.md

# S2
(cd crates/rsh-proto-redis && RSH_REDIS_REFERENCE=127.0.0.1:18170 RSH_REDIS_RECORD=mutating \
  RSH_REDIS_RECORD_OUT=$PWD/../../lab/out/rsh-proto-redis/s2.json \
  cargo test --test captured_reference record -- --nocapture)

# S3, S4 and S5
python3 crates/rsh-proto-redis/tests/fixtures/captured-redis-8.12.2/surveys.py s3 \
  lab/out/rsh-proto-redis/s1.json lab/out/rsh-proto-redis/s3.json
python3 crates/rsh-proto-redis/tests/fixtures/captured-redis-8.12.2/surveys.py s4 \
  lab/out/rsh-proto-redis/s1.json lab/out/rsh-proto-redis/s4.json
python3 crates/rsh-proto-redis/tests/fixtures/captured-redis-8.12.2/surveys.py s5 \
  lab/out/rsh-proto-redis/s1.json lab/out/rsh-proto-redis/s5.json

lab/down.sh redis-8.12.2

# Generation (no reference needed)
python3 crates/rsh-proto-redis/tests/fixtures/captured-redis-8.12.2/make_persona.py lab/out/rsh-proto-redis
```

S3 was produced by a scratch copy of `surveys.py s3` with the same commands and reading
(`lab/out/rsh-proto-redis/scratch/survey_s3.py`); `surveys.py` is that code made
self-contained. The raw recordings stay under `lab/out/` (not committed). `make_persona.py`
asserts the cross-checks named below and fails rather than guess.

## Where each persona field comes from

| Field | Source |
|---|---|
| `server.version`, `run_id`, `port`, `databases` | S1 corpus repetition 0, `INFO everything` (`redis_version`, `run_id`, `tcp_port`); `CONFIG GET databases` |
| `protocol.hello` | S1 `HELLO 3` (field order, values, module list in S1 order); `{client_id}`, `{proto}` placeholders |
| `protocol.noproto`, `version_not_integer`, `hello_syntax` | S1 probes `hello-4`, `hello-x`, `hello-option` |
| `protocol.inline`, `pubsub_allowed`, `close_commands`, `close_commands_drop_replies`, `wire` | S1 inline, pubsub-context, `http-*`, `ping-then-post`, `ping-then-host` and malformed-RESP probes |
| `auth.wrongpass`, `not_configured`, `ok` | S1 `auth-unknown-user`, `auth-password`, `auth-default` |
| `auth.noauth`, `hello_noauth` | S4 (`requirepass` set from a second connection, then cleared); the WRONGPASS text there equals S1's (asserted) |
| `errors.*` | S1 probe replies (`unknown-command`, arity, subcommand, WRONGTYPE, MULTI, scripting, CONFIG, SCAN, CLIENT, MONITOR probes); `invalid_master_port` from S2 `m-replicaof-bad`; `oom` from S4 |
| `errors.protocol.*` | S1 malformed-input probes (`multibulk-huge`, `bulk-length-huge`, `missing-dollar`, `unbalanced-quotes`, `inline-too-big`, count-string probes) |
| `command_table` | S1 `COMMAND` and `COMMAND DOCS` in RESP3 (deflated, base64), `COMMAND LIST` names |
| `commands` | decoded from the command table |
| `protected` | S1 `debug-help`, `module-load`, `module-loadex`, `module-unload` (refused while `enable-debug-command` / `enable-module-command` are `no`) |
| `config` | S1 `CONFIG GET *` (order and values); `settable` and `set_error` from S3 (57 immutable, 2 protected, 256 accepted) |
| `config_echo_exact_name` | S1 `config-get-echo` (`CONFIG GET DIR` answers `DIR`) |
| `info.*` | S1 corpus repetition 0 `INFO everything` (sections, keys, order, literal values); default and `all` section sets from the `info-default` / `info-all` probes; module sections from `INFO search`/`INFO modules` |
| `dynamics` | S1 corpus repetition 0: uptime, commands, connections, keyspace hits and misses |
| `dynamic_values` | values that varied over the 5 corpus repetitions: growth per command, per connection or per second, or jitter (range observed); `used_memory_peak_time` as an offset from the start |
| `stats` | S1 corpus repetition 0 `INFO commandstats`, `errorstats`, `latencystats` (baseline counts and percentiles; command-table order asserted) |
| `client_model` | S1 `client-info` and `client-info-later` (buffer sizes, memory terms); flag letters and `mem_subscribed` from S4 |
| `keyspace_layout` | S1 `src-scan-walk` (8 buckets, chain orders; KEYS order asserted equal) |
| `replies.*` | S1 and S2 replies of PING, MULTI, RESET, SAVE, BGSAVE, BGREWRITEAOF, REPLICAOF, MONITOR, ROLE, MODULE LIST, LASTSAVE, CLIENT INFO, the monitor feed |
| `recorded` | S1, S3 and S5 replies of commands the engine does not implement (ACL, CLIENT HELP, CLUSTER, OBJECT ENCODING, SHUTDOWN ABORT, FAILOVER, SWAPDB 0 99, READONLY, READWRITE, REPLCONF, MEMORY USAGE of the seeded keys, ACL LOG, ACL DRYRUN, COMMAND GETKEYS) with the arguments surveyed, and of the EVAL probe scripts, keyed by their SHA-1 |
| `persistence.rdb_version`, `aux` names | the RDB header the reference streamed in the corpus `psync` probe (`REDIS0017`, `redis-ver`, `redis-bits`, `ctime`) |
| `persistence.compact`, `compression` | the corpus `psync` payload: quicklist-of-listpack list, set listpack, hash listpack, plain strings, the list's listpack LZF-compressed (type bytes and the `0xC3` marker asserted); thresholds named after the `CONFIG GET` parameters that hold them (`rdbcompression yes` asserted) |
| `persistence.bgsave` | the time the reference took between FULLRESYNC and the payload in the five `psync` repetitions (its fork and save); S2 `m-bgsave`/`m-bgrewriteaof` and `clients/ref.txt` (BGREWRITEAOF right after BGSAVE answers "scheduled") |
| `replication.replid`, `new_replid` | INFO `master_replid` before the first PSYNC; the five repetitions all got one other ID (asserted), drawn when the first replica attached |
| `replication.fullresync`, `fullresync_delay`, `payload_delay`, `ping` | the five `psync` repetitions: `+FULLRESYNC <id> <offset>`, offsets 0, 14, 28, 42, 56 (one 14-byte `ping` each, asserted), `$<len>` disk-based payload, then `*1 ping`; delays are the observed ranges (event timestamps) |
| `replication.aux` | the payload's auxiliary fields in order (`used-mem` mapped to `{dyn.used_memory}`, `repl-id`/`repl-offset` asserted equal to the FULLRESYNC values) |
| `replication.diskless` | `clients/ref.txt` `redis-cli --rdb` (REPLCONF capa eof, then "until EOF marker"); the delay is the captured `repl-diskless-sync-delay 5` |
| `replication.replconf` | the S5 `REPLCONF` replies (listening-port, capa, rdb-only) |
| `acl.users`, `list_line`, `getuser_fields` | S1/S5 `ACL LIST` and `ACL GETUSER default` (field order asserted) |
| `acl.delete_closes` | S2 `m-auth-after-setuser` (`ACL DELUSER ops` while logged in as ops: `:1`, then closed) |
| `acl.log` | `clients/ref.txt` `ACL LOG` (field names and order, reason `auth`, context `toplevel`, object `AUTH`); `max_log` from `acllog-max-len` |
| `config[maxmemory].kind`, `maxmemory` | S2 `m-config-set-memory` (`abc` refused with the memory-value error); S4 `s4-oom` (`maxmemory 1` then SET refused with `errors.oom`) |
| INFO `rdb_saves`, `rdb_changes_since_last_save`, `rdb_last_save_time`, `rdb_bgsave_in_progress`, `aof_rewrite_scheduled`, `total_forks`, `sync_full`, `master_replid`, `master_repl_offset`; ROLE offset | placeholders over the scope's state; their values in the five corpus repetitions move exactly as a disk-based full sync moves them (+1 save, fork and full sync, changes reset, save time, new ID, offset +14 per ping); `dynamics.base_changes_since_save` is the repetition-0 value |
| `seed.yaml` | S1 `TYPE`, `GET`, `HGETALL`, `LRANGE`, `SMEMBERS` probes, in KEYS order |
| `responses.yaml` | S1 (`session`), S2 (`mutating`), S4 and S5 (`survey`) replies to `probes.yaml` |

## Values that are not observations

- **Engine bounds** (`limits`, except `max_bulk_len` and `max_multibulk_len`, which the S1
  boundary probes pin; `timeouts`; `limits.max_pipeline`): resource bounds of the honeypot. The
  reference has no idle timeout (`timeout 0`) and a 1 GiB query buffer; the decoy closes idle
  connections after 600 s and caps a connection's query buffer at 4 MiB.
- **`max_inline_len` 65536**: the S1 probe shows a 70 000-byte inline request refused; the exact
  boundary was not probed.
- **`miss`**: the reply to a known command the engine does not implement and no recording covers
  (the reference's syntax-error text, S1 `auth-three`).
- **`client_model.peak_reset_ms`, `shrink_ms`, `peak_period_ms`**: the reply-buffer timings
  (first cron tick, second tick, 5 s peak window) inferred from S1 `client-info` /
  `client-info-later` values, not timed.
- **`keyspace_layout.max_load` 1**: S4 adds three keys to the six seeded ones; the SCAN cursor
  after the ninth key (4 from cursor 0) is what both an 8-bucket table and one rehashing to 16
  buckets return, so the growth threshold was not observed.
- **Counters that moved only because of the corpus `psync` probe and that the engine does not
  keep** (`latest_fork_usec`, `rdb_last_cow_size`, `repl_backlog_*`,
  `total_net_repl_output_bytes`, `rdb_last_bgsave_time_sec`, `mem_replication_backlog`): kept
  at their value before the first PSYNC (equal to S1's, asserted).
- **Inferred, not observed**: the RESP types of `ACL LOG` fields (the transcript is redis-cli
  text: `count`, `entry-id` and the timestamps as integers, `age-seconds` as a bulk string);
  the diskless mark (`{rand_hex:40}`, 40 characters like the IDs); the ping period
  (`repl-ping-replica-period 10`, the 2.5 s capture saw only the first ping).
- **`expire_cycle_cpu_milliseconds`**: rises by about 0.02 ms per second on the reference; a
  dynamic value cannot express a fraction per second, so it stays at the repetition-0 value.
- **`reply_buffer_shrinks`**: modelled as one per connection (77 shrinks over 91 connections
  between repetitions).
- **`run_id`**: the S1 value. The reference draws a new one per start; a farm deploying several
  decoys from this persona should give each its own.

## Lab artefacts in the persona

These are properties of the lab machine, faithfully captured, that a deployment may want to
override: `os:Linux 7.0.14-linuxkit aarch64` and `arch_bits`, `monotonic_clock:ARM CNTVCT`,
`total_system_memory`, `executable:/data/redis-server`, the memory figures, `laddr` and client
addresses (`10.231.12.10`, `10.231.12.2`, supplied by the caller's `ConnInfo`).

## Sessions S6 to S10: data types, commands and replication (2026-12-21 and 22)

Same image, lab reference and network as above, on an x86_64 host. Each script was run
against a fresh `lab/up.sh redis-8.12.2` and the reference taken down afterwards. The
transcripts are kept beside this file, replies escaped byte for byte.

| Session | Date (UTC) | Script | Transcripts | What was recorded |
|---|---|---|---|---|
| S6 | 2026-12-21 | `surveys_s6.py` | `s6/` | replication (disk and diskless, `REPLCONF`, `ACK`, keepalive), ACL rules, memory units, sorted sets, streams, bitmaps, HyperLogLog, blocking commands, `OBJECT`, `MEMORY USAGE`, `WATCH`, a read-only replica |
| S7 | 2026-12-21 | `surveys_s7.py` | `s6/rdb.json`, `propagation.json`, `errors.json`, `zmore.json` | the RDB form of sorted sets, what a replica receives, further error texts |
| S8 | 2026-12-21 | `surveys_s8.py` | `s8/` | the last stream ID, corrupt HyperLogLogs, key patterns after `allkeys`, memory of expiring strings, encodings after modification, a blocked command whose key changes type |
| S9 | 2026-12-21 | `surveys_s9.py` | `s9/` | ACL selectors, `BITFIELD`, set, string, key, scan and random-member commands, and what a replica receives of them |
| S10 | 2026-12-21 | `surveys_s10.py` | `s10/` | `MEMORY USAGE` of long keys, large strings, HyperLogLogs and strings grown in place |

Persona values taken from these sessions (`replication`, `acl` rule errors and new-user rules,
`config` memory kinds, all of `data_types`, the `OBJECT HELP` and `MEMORY HELP` recordings)
were written into `persona.yaml` after it was generated. **`make_persona.py` does not produce
them**: it reads the S1 to S5 outputs under `lab/out/`, and running it again would drop these
values.

`data_types.object.memory` is a model fitted to the S6 and S10 figures, not a list of replies:

- `key_tiers`: the key's string header (2 bytes from 32, 4 from 253, 8 from 65530 bytes of
  key) plus 8 bytes from 128 bytes of key. S10 saw +2 at 127 and +10 at 128, 250; +12 at 254
  to 5000; +16 at 65535. The exact starts at 253 and 65530 follow the string library's type
  limits and were not probed one by one.
- `size_classes`: the classes up to 16384 bytes were observed; the larger ones continue with
  four classes per doubling (the allocator's published scheme), checked at 20480, 32768,
  40960, 81920, 114688, 1048576 and 5242880.
- `sparse_hll_doubles`: fitted to the figures for 1 to 200 elements.

Scripts, `SORT`, `LCS`, `INCRBYFLOAT`, `XINFO` and consumer groups were probed and are not
implemented; `tests/captured_types.rs` lists each such reply with its cause.

## Sessions S11 to S14: the image without its modules (2026-12-22)

The persona now describes the same image started without its modules. The official image
loads them only through its entrypoint (`/usr/local/bin/docker-entrypoint.sh`, the
`--loadmodule` arguments), so `--entrypoint redis-server` gives a Redis with none but the
built-in `vectorset`. A decoy that advertises a module must answer every command of it, which
this one cannot; a module-less server is a real and common deployment.

| Session | Script | Transcripts | What was recorded |
|---|---|---|---|
| S11 | `surveys_s11.py` | `s11/` | HELLO, COMMAND COUNT/LIST/DOCS, CONFIG GET *, INFO modules, MODULE LIST, ACL CAT, module commands as unknown commands; admin, config, key, sorted set, script, stream and geo forms of core commands |
| S12 | `surveys_s12.py` | `s12/` | CONFIG SET with a word, a negative and a large number on every parameter |
| S13 | `surveys_s13.py` | `s13/` | CLIENT UNBLOCK, the vector set commands on missing keys, SET conditions, REPLICAOF, CLIENT TRACKING |
| S14 | `record` test, `surveys_s11.py ... identity` | (in `responses.yaml`) | session group, then identity, on one server start; the survey group on a second |

S14 ran on the lab network of `lab/refs/redis-8.12.2/compose.yaml`, with an override that
sets `entrypoint: ["redis-server"]` and `user: redis` for the cache and nothing else, on an
x86_64 host (S1 was arm64). `apply_s11.py` wrote the module-dependent persona fields from
S14's identity capture (command table, HELLO and MODULE LIST module lists, INFO Modules
section, ACL categories, CONFIG parameters without the 80 module ones and in S14's order),
`apply_s12.py` the CONFIG SET checks from S12, and `apply_s14.py` the descriptor number of the
client line (10: a server without modules holds fewer files open; checked the same day with
and without modules on one host, 10 against 20).

`apply_s14.py` also replaced, in `responses.yaml`, the replies the modules were part of
(HELLO, COMMAND, CONFIG GET *, MODULE LIST, ACL CAT, CLIENT INFO) with S14's, and derived the
four whole-INFO replies from S1's: S1's lines without the module sections, the Modules section
as S14 answered, the command statistics in S14's command order. It asserts that the field
names equal those of S14's own INFO reply. The host facts in them (arm64, kernel, memory,
build id) stay those of S1. The live check of `captured_reference.rs` against the module-less
server confirms every other restart-stable session probe byte for byte; it differs only where
the host does (`INFO`), and in `tot-net-out` by the digits of the client id.

**Known limit**: the memory figures of `INFO memory` are still those of S1's server, which had
the modules loaded. On x86_64 a server without them starts with about 0.7 MB less
(`used_memory_startup` 806792 against 1487568).

## Session S15: core commands the decoy computes (2026-12-22)

`surveys_s15.py PORT OUTDIR` against the module-less server, on the same x86_64 host:
`s15/core.json` (`MIGRATE`, `ACL DRYRUN` and `GENPASS`, `CLIENT` subcommands, `SWAPDB`,
`WAIT`, `MSETEX`, float increments, `LCS`, `SORT`, sorted-set combinations, `COMMAND
GETKEYS`, scripts and functions, hash field and stream group commands on missing keys) and
`s15/ranges.json` (exclusive interval bounds, `XREAD … +`, lexical ranges over different
scores). The texts went into `data_types.core` of the persona; the fixed answers of a few
forms (`FAILOVER`, `LATENCY`, `FUNCTION DUMP`…) are `recorded` entries whose transcripts are
in `s11/`. `tests/captured_types.rs` (`core_commands`) replays both files; the differences it
allows are listed there with their causes. Two of them come from the capture host: an x86_64
server prints `INCRBYFLOAT` results from an 80-bit long double (`205.10000000000000001`), the
persona's arm64 host has a 128-bit one and prints `205.1`.

## Sessions S16 to S28: commands the decoy answered with a miss (2026-12-23 and 24)

The reference was the same image as above, started on its own, without its modules, on an
x86_64 host, published on a loopback port:

```sh
docker run -d --name rsh-proto-redis-ref --hostname nwt-cache01 \
  --domainname northwind-trading.example -p 127.0.0.1:PORT:6379 --cap-drop NET_RAW \
  --ulimit core=1:1 --entrypoint redis-server --user redis \
  redis:8.12.2-alpine@sha256:7c001f908c1ff6b7cb87fabf75dce17abea4de0f4a4a1e26d94a43a7c2a4ddb2
```

Each `surveys_sNN.py PORT sNN` was run from this directory (`scenes.py` records the format:
a scene starts after `FLUSHALL`, `SCRIPT FLUSH`, `FUNCTION FLUSH` and `CONFIG RESETSTAT`, and
the replay gives each scene a fresh decoy). `docker restart` ran between most surveys. Nothing
here replaces a value of S1: where the x86_64 reference differs from the arm64 one in a value
of the host, the persona keeps S1's.

| Session | Last transcript (UTC) | What was recorded | Persona fields it filled | Replayed by |
|---|---|---|---|---|
| S16, S16b, S16c | 2026-12-23T22:02 | stream consumer groups, `XINFO`, `XREADGROUP`, `XACK`, `XPENDING`, `XCLAIM`, `XAUTOCLAIM`, `XSETID`, `XACKDEL`, `XDELEX`; times, precedence and listpack nodes; refusals and their order | `data_types.streams` group texts | `captured_groups.rs` |
| S17, S17b | 2026-12-23T22:35 | hash field expiry (`HEXPIRE` family, `HSETEX`, `HGETEX`, `HGETDEL`), order of checks, conversions, watched keys, `INFO keyspace` | `data_types.hash_commands.expiry`, `subexpiry` of the keyspace line | `captured_hashes.rs` |
| S18 | 2026-12-23T22:43 | `DUMP` payloads of every type, `RESTORE`, its options, payloads that do not load | `data_types.core.dump` | `captured_dump.rs` |
| S19 | 2026-12-23T22:48 | the geospatial commands: scores, positions, geohashes, distances, search shapes and order, stores, refusals | `data_types.geo` | `captured_geo.rs` |
| S20 | 2026-12-23T22:53 | `DIGEST`, `SET IFDEQ`/`IFDNE`, `DELEX` | the digest texts of `data_types.core` | `captured_digest.rs` |
| S21 | 2026-12-23T22:59 | refused arguments: `CONFIG SET` values and names, `REPLICAOF`, `REPLCONF`, `CLIENT SETINFO`, `CLIENT LIST`/`KILL` filters, overflowing numbers | `kind` and `alias_of` of the configuration parameters, texts of `data_types.core` | `captured_arguments.rs` |
| S22 | 2026-12-23T23:21 | scripts that do not compile, what a script returns and raises, the libraries, functions, the scripts lock and attack tools send | `data_types.lua` | `captured_scripts.rs` |
| S23 | 2026-12-23T23:49 | the slow log, `MEMORY USAGE` of larger encodings and of strings changed in place, `OBJECT FREQ` under an LFU policy | `data_types.slowlog`, `object.idle_unavailable`, the memory model's `hashtable`, `quicklist_nodes`, `stream` and `string_preallocation_max` | `captured_usage.rs` |
| S24 | 2026-12-24T00:00 | users made with `ACL SETUSER`: refused commands, keys and channels, first-argument rules, `MULTI`, `EXEC` after a change, scripts, `redis.acl_check_cmd`, `ACL LOG` and its grouping, revoked and deleted users | `acl.denied`, `acl.log.denied`, `group_ms`, `group_scan`, `rule_errors.first_arg_of_subcommand`, `core.dryrun_no_channel`, `lua.server.acl_check_*` | `captured_acl.rs` |
| S25 | 2026-12-24T00:04 | `CLUSTER` without cluster support, the arguments of `LOLWUT`, and 38 of its outputs (`s25/lolwut_outputs.json`) | `data_types.lolwut` (its `outputs` are that file's); the fixed `LOLWUT` entry of the recorded replies was removed | `captured_cluster.rs` |
| S26 | 2026-12-24T06:23 | permissions again: rules in upper and mixed case, rules that replace earlier ones, shard channels, an `EXEC` that may not run, patterns with spaces, `DRYRUN`, `ACL LOG` counts | `acl.denied.exec_abort` | `captured_acl.rs` |
| S27 | 2026-12-24T08:33 | what a script's libraries answer (`cjson`, `cmsgpack`, `struct`, metatables, seeded random numbers, commands a script sends), help texts, refused arguments, stream trimming and deletion rules, field order of a hash with expiry, `CONFIG SET` checks, number texts, function payloads, `MEMORY USAGE` of sorted sets held in trees and of expiring fields, the nodes of long lists | `data_types.lua`, `streams`, `object.memory.btree`, `hashtable.ttl_embedded`/`ttl_apart`, the `HELP` recordings, `config` kinds, `core.script_arguments` | `captured_scripts.rs` |
| S28 | 2026-12-24T14:55 | `COMMAND GETKEYSANDFLAGS` over every command that names keys, `ACL DRYRUN` and executed commands of users with `%R~` or `%W~` only and with selectors, how key and channel patterns add up, the script cache seen from two connections, the digest of a script nobody sent, a refused `AUTH`, shebang lines, `FUNCTION RESTORE`, `EXPIRE`/`ZRANK`/`ZSCAN`/`HOTKEYS` refusals, pattern, format and replication refusals of scripts, the order `pairs` walks the library tables, `XSETID` against group counters, blocked commands whose keys or user change | `core.getkeys_invalid`, `core.expire_unsupported`, `core.function_libraries`, `lua.walk_order`, the pattern, format, `select`, `insert`, `bad_self` and replication texts of `lua`, `HOTKEYS` recordings | `captured_keys.rs` |

`data_types.object.stats` (the fields of `MEMORY STATS` and their order) was read from the
same server with one-off `MEMORY STATS` probes in RESP2 and RESP3, on an empty server and
with keys in one and two databases, with and without expiring keys, and is not replayed: its
values are measurements of the process. `overhead.total` is the sum of the startup, script cache,
function cache, script machine and hash template figures and the databases' tables (a probe with
one script loaded showed `lua.caches` counted). The sizes it derives the per-database figures from
(an empty table, 232 bytes; the table of a database that holds keys, 328; 32 for each key;
296 and 16 for expiring keys; 8 a slot, at least 4) are x86_64 ones. The absolute totals are
the persona's arm64 values of S1.

Constants of the mechanisms that a survey does not show directly were measured on the same
server with one-off probes that are not kept; S23 and S24 replay their effect:

- memory: the overhead, bucket and entry sizes of hash tables, the node sizes of lists and
  streams, the sizes of consumer groups, consumers and pending entries, and how a string
  changed in place grows, from `MEMORY USAGE … SAMPLES 0` over series of sizes. The figures
  of streams with several nodes, groups and consumers are approximations of those series;
- LFU: a new key starts at 5, the first read makes it 6, `OBJECT`, `EXISTS`, `TYPE` and `TTL`
  do not count, a key written before the policy was chosen reads 0;
- slow log: at most 32 arguments and 128 bytes of each are kept, which arguments are
  replaced by `(redacted)`;
- scripts and `CONFIG SET`: which argument values each parameter accepts.

`slowlog.duration_us` and `command_duration_us` are chosen ranges, not observations: the decoy
does not time its commands, and durations differ from host to host.

Further mechanisms measured with one-off probes and replayed only in part:

- scripts: a table is walked in the order of Lua 5.1's `ltable.c`, its string hash taken over
  every byte; `math.random` is the C library's `drand48`, one state for the whole server,
  which starts at `0x1234ABCD330E`; a built-in called through `pcall` is named `?` and has no
  position; a number out of the integer range replies -9223372036854775808 on this x86_64
  host (another machine may differ; the persona holds the value);
- numbers: doubles are written with `fpconv_dtoa` (grisu2), which is not always the shortest
  text; the image's C library is musl, whose trigonometry the geo commands round as;
- memory of a tree of a sorted set: bytes of leaves, inner nodes and of the table from
  `MEMORY USAGE … SAMPLES 0` over series of members of one length added in score order. The
  only leaf grows with the members added and the figure matches the series at all but about
  one count in a hundred. A hash table being rehashed counts both tables on the reference and
  one in the decoy;
- a positive blocking timeout too small for a double is read as a long double and waits one
  millisecond.

The geohash cell walk of `src/geohash.rs` was first written as a throwaway model and compared
with the server on 7200 random `GEOSEARCH` calls (four seeds, no difference); S19 is the
recorded check of the engine itself.

`ACL GETUSER` of a user holding a first-argument rule with a space (`+get|x y`) was left out of the
captures. The decoy lists the rule.
