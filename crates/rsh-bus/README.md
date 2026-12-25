# rsh-bus

The transport between the honeyfarm (zone Z1, processes hostile input, holds a write-only
credential) and the data platform (zone Z3, never connects towards the farm). See
`docs/02-architecture.md` §2.8, §8, §9 and `docs/07-security-safety-legal.md` §2.1, §4.

Payloads are opaque bytes with a subject and headers. The crate knows nothing about the event
schema. It depends only on `rsh-base` (for `Env`) and external crates.

## Modules

| Module | What it holds |
|---|---|
| `traits` | `Publisher`, `Consumer`, `ConsumerSource`, `Provisioner`, `KvStore`, `KvSource` (async, object-safe via `async-trait`) |
| `message` | `Headers`, `OutboundMessage`, `PublishAck`, `Delivery` (+ `Acker`), well-known header names, dead-letter message builder |
| `config` | Declarative `Topology` (`StreamSpec`, `ConsumerSpec`, `KvBucketSpec`), all serde |
| `memory` | `MemoryBus`: in-memory backend with the same semantics as JetStream |
| `jetstream` | `JetStreamPublisher` (write-only), `JetStreamBus` (provisioning, consumers, KV), `JetStreamKv`, `NatsConfig` (servers, credentials, TLS), atomic batches (NATS 2.12) |
| `spool` | `SpoolingPublisher` (store-and-forward), `Journal` (segmented on-disk log), `codec` (record format) |
| `telemetry` | `BusMetrics` → `HealthSnapshot`, `BusEvent`, `BusObserver`, `Telemetry` |
| `subject` | Subject, name and key validation and matching (shared by both backends) |

## Public API sketch

```rust
// Farm node: write-only.
let bus = JetStreamPublisher::connect(&nats_cfg, PublishSettings::default()).await?;
let farm = SpoolingPublisher::start(Arc::new(bus), spooling_cfg, env, telemetry).await?;
farm.try_submit(OutboundMessage::new("rsh.farm.http", payload)
    .content_type("application/json").schema_version("1"))?;   // never blocks
farm.submit(msg).await?;                // waits at most max_block_ms, then SubmitError::Full
let health: HealthSnapshot = farm.health();
farm.shutdown(Duration::from_secs(2)).await?;

// Platform side: privileged.
let admin = JetStreamBus::connect(&admin_cfg, telemetry).await?;
admin.provision(&topology).await?;                         // Provisioner
let c = admin.bind_consumer("EVENTS", "ingest").await?;    // ConsumerSource
for d in c.fetch(256, Duration::from_secs(1)).await? {     // Consumer
    match validate(&d.payload) {
        Ok(_) => d.ack().await?,
        Err(e) if transient(&e) => d.nak(Duration::from_secs(5)).await?,
        Err(e) => d.dead_letter(&e.to_string()).await?,    // quarantine
    }
}
// Replay from a point in time: an ephemeral consumer, removed when dropped.
let r = admin.bind_from_time(&StartTimeSpec::new("EVENTS", start)).await?;  // ConsumerSource
let admin = JetStreamBus::with_config(client, &admin_cfg, telemetry)?;  // own client, same prefix
let kv = admin.open_kv("ACTORS").await?;                   // KvSource -> Arc<dyn KvStore>
let rev = kv.compare_and_set("actor.42", state, None, Some(Duration::from_secs(3600))).await?;
```

`MemoryBus` implements `Publisher`, `Provisioner`, `ConsumerSource` and `KvSource`;
`MemoryBus::publisher()` gives a publish-only handle.

### Trait contracts (identical on both backends, proven by one shared test suite)

* `publish` returns once stored: `PublishAck { stream, sequence, duplicate }`. A repeated
  idempotency key (`Nats-Msg-Id`) within the stream's deduplication window returns
  `duplicate: true` and the original sequence. No stream for the subject → `BusError::NoStream`.
* `publish_ordered(messages, step) -> Vec<Attempt>` publishes so that no message is stored
  after one before it failed for a passing reason: the attempts are a prefix of the messages,
  ending at the first transient failure (by default, one `publish` after another).
  `batches_in_order()` says whether that costs no throughput.
* `fetch(max, max_wait)` returns up to `max` messages in stream order (redeliveries first), as
  soon as one is available, or an empty batch after `max_wait`.
  A JetStream pull still unanswered 30 s after `max_wait` fails with `Backend` (a restarted
  server forgets the request), so a fetch always returns.
* `ack` stops redelivery. `nak(delay)` redelivers after `delay`, with `delivery_count + 1`.
  An unsettled delivery comes back after the consumer's `ack_wait`. `in_progress` resets it.
* A message is delivered at most `max_deliveries` times. A `nak` at the limit, or a fetch
  that finds it over the limit (ack wait expired), dead-letters it instead.
* `dead_letter(detail)` quarantines immediately. The message is published to the consumer's
  `dead_letter_subject` with its original headers and payload, plus `Rsh-Dlq-Reason`
  (`max-deliveries` or `rejected`), `Rsh-Dlq-Detail` (sanitised, at most 512 bytes),
  `Rsh-Dlq-Original-Subject`, `Rsh-Dlq-Stream`, `Rsh-Dlq-Consumer`, `Rsh-Dlq-Sequence`,
  `Rsh-Dlq-Deliveries`, `Rsh-Dlq-Original-Msg-Id`, and `Nats-Msg-Id: dlq:<stream>:<consumer>:<seq>`.
  A delivery carries no `Nats-*` header but `Nats-Msg-Id`: what the server adds (the batch
  headers among them) is left out, so that a message can be published again as it came.
  If that publish fails, the original stays pending and comes back after `ack_wait`. Without
  a dead-letter subject the message is dropped and counted.
* `bind_from_time(spec)` delivers the stream's messages published at or after `spec.start`
  (with `filter_subjects`), through an ephemeral consumer that the server removes after
  `inactive_threshold_ms` and the memory backend when the handle is dropped. Its delivery
  policy (`max_deliveries`, dead-letter subject) is enforced as for durable consumers.
  Backends without it return `BusError::Unsupported`.
* `BusError::TooLarge { limit }` carries the configured limit, or the server's `max_payload`
  (or the bucket's value limit) when the server refused the message.
* KV: `get` returns `None` for absent, deleted or expired keys. `compare_and_set(None)` creates
  only if the key is absent (deleted counts as absent). `compare_and_set(Some(rev))` writes only
  if the last write to the key has revision `rev`. Otherwise `BusError::KvConflict`. TTLs are
  rounded up to whole seconds and need `per_key_ttl: true` on the bucket (else
  `BusError::TtlNotEnabled`). `watch(pattern)` streams future puts and deletes.

## Configuration reference

All structs are serde with `deny_unknown_fields`. Durations are explicit-unit integers.

```yaml
topology:
  streams:
    - name: EVENTS                 # [A-Za-z0-9_-]{1,64}
      subjects: ["rsh.farm.>"]
      max_age_secs: 604800         # 0 = unlimited
      max_bytes: 0                 # 0 = unlimited
      max_messages: 0
      max_message_bytes: 0         # 0 = server default
      replicas: 1                  # 1..=5
      duplicate_window_secs: 120   # keyed by Nats-Msg-Id; must be <= max_age_secs
      storage: file                # file | memory
    - { name: QUARANTINE, subjects: ["rsh.dlq.>"] }
  consumers:
    - stream: EVENTS
      name: ingest
      filter_subjects: []
      ack_wait_ms: 30000
      max_deliveries: 5
      dead_letter_subject: rsh.dlq.ingest   # must be captured by another stream
      max_ack_pending: 1000
  kv_buckets:
    - { bucket: ACTORS, max_age_secs: 0, per_key_ttl: true, max_bytes: 0, max_value_bytes: 65536, replicas: 1, storage: file }

nats:
  servers: ["tls://bus-1:4222"]
  name: farm-01
  auth: { kind: user_password, user: farm-01, password: { from: file, value: /run/secrets/bus } }
  # or { kind: token, token: {...} } | { kind: nkey, seed: {...} } | { kind: credentials_file, path: ... }
  tls: { require: true, tls_first: false, ca_file: /etc/rsh/ca.pem, client_cert_file: ..., client_key_file: ... }
  inbox_prefix: _INBOX_farm-01     # give each credential its own
  connect_timeout_ms: 5000
  request_timeout_ms: 5000         # API requests and publish acknowledgements
  retry_on_initial_connect: false
  jetstream_domain: hub            # optional: API prefix $JS.hub.API (leaf nodes)
  jetstream_api_prefix: null       # optional, exclusive with the domain: e.g. JS.acc-a.API
                                   # (the server must map or import `<prefix>.>` onto `$JS.API.>`
                                   # and, for KV writes, `<prefix>.$KV.>` onto `$KV.>`)

spooling:
  producer_id: farm-01             # header Rsh-Producer-Id, prefix of generated idempotency keys
  queue_max_messages: 10000
  queue_max_bytes: 67108864
  max_block_ms: 50                 # longest submit() waits for queue space
  publish_timeout_ms: 2000         # slower than this counts as failed -> spool
  batch_size: 64                   # messages handled together
  order: auto                      # auto | strict | relaxed, see "Order"
  retry_initial_ms: 200
  retry_max_ms: 10000
  max_payload: 1048576
  spool:
    dir: /var/lib/rsh/spool
    max_bytes: 268435456           # >= 2 x segment_bytes
    segment_bytes: 16777216        # >= max_record_bytes + 28
    max_record_bytes: 1114112
    max_age_secs: 86400            # older records are dropped, not replayed (0 = never)
    fsync: { interval_ms: 1000 }   # always | { interval_ms: N } | never
    on_full: drop_oldest           # drop_oldest | reject_new
```

Secrets are `{ from: inline | file | env, value: ... }`; `Debug` redacts inline values.

### Streams are append-only

`stream_config` sets `deny_delete`, `deny_purge` and `allow_rollup: false`, and the publisher
refuses `Nats-*` headers other than `Nats-Msg-Id`, so a compromised farm cannot roll up, purge
or TTL-expire evidence. Retention is by limits only (age, bytes, count; oldest discarded first).

### Server permissions for the write-only farm credential

`JetStreamPublisher` makes no JetStream API call: it publishes and waits for the stream's
acknowledgement on its reply inbox. This is enough (tested):

```
{ user: farm-01, password: ..., permissions: {
    publish:   { allow: ["rsh.farm.>"] }
    subscribe: { allow: ["_INBOX_farm-01.>"] } } }
```

With it, binding a consumer, provisioning, pulling (`$JS.API.CONSUMER.MSG.NEXT…`), publishing
outside `rsh.farm.>` and subscribing to the event subjects all fail. NATS reports permission
violations asynchronously, so these surface as timeouts or backend errors, not as
`BusError::PermissionDenied`.

Per-actor KV state needs read access to the bucket, which the event credential must not have.
Use a second credential scoped to the bucket. Its exact permission list is not tested here.

## Store-and-forward spool

* The hot path (`try_submit`) only touches a bounded memory queue. `submit` waits at most
  `max_block_ms`. Every message gets `Rsh-Producer-Id` and, if absent, an idempotency key
  `<producer_id>-<32 hex>` from `Env` randomness.
* A forwarder task publishes queued messages in batches. On a transient failure or a publish
  slower than `publish_timeout_ms`, the failed message and every message after it (in the
  ordered modes, see below) go to the journal, in order. While the journal holds anything, new messages are appended behind it.
  Replay is oldest first, with exponential back-off between failed attempts.
* Permanent refusals (`BusError::is_transient() == false`, e.g. payload above the server limit)
  are dropped and counted as `dropped_rejected` so one bad message cannot block the spool.
* **Drop policy.** `drop_oldest` (default): an append that would exceed `max_bytes` deletes the
  oldest segment and counts its unforwarded records in `dropped_oldest`. `reject_new`: the
  append is refused, messages stay in the memory queue, and once that is full too callers get
  `SubmitError::Full { spool_full: true }`. In both modes records older than `max_age_secs` are
  dropped at replay (`dropped_expired`); whole expired segments are deleted.
* **Format** (`spool::codec`). Segment `<20-digit index>.seg` = `"RSHSPOOL"`, version, then
  records `magic "RSB1" | body_len u32 | crc32(len ‖ body) | body`. The body holds a timestamp,
  subject, headers and payload, all length-prefixed and bounds-checked. A `cursor` file
  (checksummed, replaced atomically) records the next record to forward. A `LOCK` file holds an
  advisory lock, so a second process on the same directory is refused.
* **Recovery.** On open every segment is parsed. The reader stops at the first short, oversized,
  bad-magic, bad-checksum or malformed record, and everything before it is kept. The active
  segment is truncated to its valid prefix (a torn final write costs one record). Earlier
  segments keep their valid prefix. A missing, corrupt or out-of-range cursor restarts at the
  oldest record. Replays are safe because of the idempotency key, provided they happen within
  the stream's deduplication window: keep `spool.max_age_secs` below `duplicate_window_secs` if
  you need exactly-once.
* **fsync.** `always` syncs data after each append batch, the cursor after each commit, and the
  directory after segment creation. `interval_ms` syncs at most once per interval (a host crash
  can lose that interval, a process crash loses nothing). `never` leaves it to the OS.
* `shutdown(grace)` publishes or spools what is queued, then flushes. Dropping the publisher
  without `shutdown` aborts the forwarder and loses the memory queue (the journal is intact).

### Order

`order: auto` (default) publishes a batch with `publish_ordered` when the publisher says that
costs nothing (`batches_in_order`), and all at once otherwise. `strict` always uses
`publish_ordered`, one message after another where batches are not possible. `relaxed` always
publishes all at once: after a partial failure, later messages of the batch may be stored
before the replayed one.

`MemoryBus` keeps order. JetStream keeps it at no cost on NATS 2.12 or later, through atomic
batch publish: runs of messages that have an idempotency key and go to one stream are stored
together or not at all (at most 256 a batch). A subject is batched once one of its messages
has been acknowledged, which tells its stream. Everything else is published one at a time: the
first message of a subject, streams without `allow_atomic_publish` (`provision` sets it on 2.12
or later; a stream that answers that it is disabled is not asked again for 60 s), a batch the
server declines, and an older server behind a leaf node.

A `Publisher` that wraps another one has to forward `publish_ordered` and `batches_in_order`,
or `auto` publishes its batches all at once.

## Health and metrics

`HealthSnapshot` (serde): `connected`, `queue_depth`, `queue_bytes`, `spool_records`,
`spool_bytes`, `spool_segments`, `submitted`, `published`, `publish_failures`, `duplicates`,
`spooled`, `replayed`, `rejected_full`, `dropped_{oldest,expired,corrupt,rejected}`, `delivered`,
`redeliveries`, `acked`, `nakked`, `dead_lettered`, `publish_latency` (count, sum, max, last,
histogram with bounds `LATENCY_BUCKETS_US`). `BusEvent` (serde, tagged `event`):
`connection_changed`, `spool_engaged`, `spool_drained`, `spool_recovered`, `dropped`,
`backpressure`, `redelivered`, `dead_lettered`, `health_report`. Pass a `BusObserver` in
`Telemetry`; call `SpoolingPublisher::emit_health()` on a timer for periodic reports.
`prometheus_text(&snapshot, "rsh_bus", &[("node", "farm-01")])` renders a snapshot in the
Prometheus text exposition format (gauges, `_total` counters, the latency histogram in seconds
with cumulative buckets); serving it is the caller's job.

## Verified against a real system, and not

**Verified.** Against `nats:2.12-alpine` (nats-server 2.12) in Docker, the same suite
(`tests/common/suite.rs`) passes on JetStream and on `MemoryBus`. It covers: ordered publish,
fetch and ack; bounded batches; binary payloads; header round-trip; deduplication; NoStream,
invalid subject and reserved header errors; nak with delay; ack-wait redelivery; in-progress;
dead-lettering at the delivery limit (via nak and via ack-wait expiry) with all diagnostic
headers; explicit dead-letter with sanitised detail; durable resume; independent consumers;
filter subjects; KV get, put, CAS create, update and conflict, delete then re-create, value
size limit, key validation, watch order, per-key TTL expiry and `TtlNotEnabled`. The write-only
credential test also runs against that server.

On the same server image:

* `tests/batches.rs`: a batch is stored together and in order (600 messages in three batches);
  a message too large for the stream is refused alone and the others keep their order; a
  stream without `allow_atomic_publish` and two interleaved streams; a paused server stops the
  run at the first message, and sending it again keeps the order; key listing asks the server
  for the keys under a prefix only.
* `tests/spool.rs`: a publisher that loses some messages of a batch still ends in order.
* `tests/topologies.rs`: a leaf node with a JetStream domain of its own in front of the server
  that holds the data (publish, consume, KV, batches, through the leaf), and accounts that only
  import: a platform account with the whole JetStream API under a prefix, and a farm account
  that imports the event subjects and reads nothing. The imports and exports that setup needs:

  ```
  DATA exports:     { service: "$JS.API.>", response_type: stream }, "$JS.ACK.>", "$JS.FC.>",
                    "$KV.>", "rsh.farm.>", { stream: "_INBOX_platform.>" }
  PLATFORM imports: "$JS.API.>" as "JS.data.API.>", "$KV.>" as "JS.data.API.$KV.>",
                    "$JS.ACK.>", "$JS.FC.>", "rsh.farm.>", the inbox stream
  FARM imports:     "rsh.farm.>"
  ```

**Assumed, not verified.**

* TLS, NKey, token and `.creds` authentication: config paths only. Only user and password are
  exercised.
* `MemoryBus` byte accounting for `max_bytes` (subject + headers + payload) is not JetStream's
  exact on-disk accounting. Count and age retention match.
* The `async-nats` error mapping (`TooLarge` from `MaxPayloadExceeded`, `NoStream` from "no
  responders") is from reading the client source. It is only partly tested.
* Behaviour of KV expiry markers in `watch` on JetStream. It is not part of the contract.
* Spool fsync durability under real power loss: untested; only process-level crash recovery is.

## Known gaps and follow-ups

* With `order: relaxed`, or `auto` where batches are not possible (NATS before 2.12), later
  messages of a partly failed batch may be stored before the failed one is replayed
  (duplicates are deduplicated). `strict` keeps the order at one round trip a message.
* A batch whose final acknowledgement is lost is published again one message at a time; the
  idempotency keys make that safe within the deduplication window.
* Dead-lettering is publish-then-terminate. A crash in between yields a duplicate in the
  quarantine stream, deduplicated by its `Nats-Msg-Id` within that stream's window.
* The server-side consumer redelivers without limit (`max_deliver: -1`). The delivery limit is
  enforced by this crate when a consumer runs, using the policy stored in consumer metadata
  (`rsh.max_deliveries`, `rsh.dead_letter_subject`).
* Topologies were run with user and password on NATS 2.12 only: no operator-mode (JWT)
  accounts, gateways, superclusters or a replicated cluster.
* `BusError::TooLarge { limit: 0 }` remains possible only when the client has no server info
  yet (not connected).
* No OpenTelemetry exporter, and no HTTP endpoint: `prometheus_text` renders, the caller
  serves (rsh-workers serves it as `rsh_workers_bus_*` on its operations endpoint).
* `KvStore::keys(prefix, limit)` (default `Unsupported` for other implementations): the
  memory bucket filters its live keys; JetStream asks an ordered consumer for the subjects
  under the prefix only (headers only, last value per subject), so its cost grows with the
  keys under the prefix (up to its last `.`; the rest of the prefix is filtered here).
* `KvStore::keys_after(prefix, after, limit)`: the smallest `limit` live keys above `after`, in
  byte order, for a caller that must reach every key of a large bucket (the workers' orphan
  sweep). The server has no cursor, so JetStream reads every key under the prefix on each call
  and keeps at most `limit + 1` of them in memory.

## Tests

```
cargo test                  # unit + memory suite + spool + property tests + JetStream, batches
                            # and topologies (Docker)
cargo test --test jetstream_suite -- --nocapture   # prints a skip notice without Docker/image
```

The shared suite (memory and JetStream) includes key listing (prefix, limit, cursor, deleted
and expired keys, an empty bucket) and the start-time consumer. A second JetStream test covers a
domain and an API prefix, and that a prefix nothing serves fails.

The JetStream tests start containers `rsh-bus-test-<pid>-<n>` from a local `nats:2.12-alpine` or
`nats:alpine` image (override with `RSH_BUS_NATS_IMAGE`; never pulled), bind `127.0.0.1` on an
ephemeral port, and remove them on drop.
