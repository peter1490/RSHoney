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
| Modules loaded by the image | timeseries 81200, bf 81200, vectorset 1, search 81201, ReJSON 81200 |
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
  (`repl-ping-replica-period 10`, the 2.5 s capture saw only the first ping); a created user's
  rules before SETUSER's (none: `ACL LIST`/`GETUSER` of a created user were not captured);
  memory units of `maxmemory` (none accepted: only `abc`, `1` and `0` were captured).
- **Not in this persona** (the engine supports them, nothing captured them): `REPLCONF ACK`
  (answered like any other unlisted option), write propagation on the stream
  (`replication.propagate`), keepalive bytes before a payload, `BGSAVE` during a save,
  `ACL SETUSER` rule errors, `ACL DELUSER default`.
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
