# rsh-recorder

Records everything that happens on a decoy connection so that an analyst can open it in
standard tools and so that it can serve as evidence (plan: `docs/02-architecture.md` §2.7,
`docs/06-data-pipeline-and-intelligence.md` §1 and §8, requirements B1 and FR-20 to FR-23,
`docs/07-security-safety-legal.md` §4 and §6).

Standalone: depends only on `rsh-base` and external crates. Storage (`ObjectSink`) and event
delivery (`RecorderObserver`) are traits defined here.

## What it produces per session

| Artifact | Content |
|---|---|
| `wire.pcapng` | Wire-layer streams (encrypted, if TLS) and UDP datagrams, as a synthesised TCP/UDP conversation. The TLS key log is embedded as a Decryption Secrets Block (DSB) placed before the packets. |
| `plaintext.pcapng` | Clear-text streams inside TLS, using the same addresses and ports, in a separate file (so they do not mix with the wire stream). |
| `raw.pcapng` | Raw packets supplied by the caller (for example the userspace network stack), written unchanged with the caller's link type, plus the DSB. |
| `keylog.txt` | The TLS key log in `SSLKEYLOGFILE` format, also stored separately. |
| `notes.jsonl` | Semantic notes from the caller: `{"at","mono_ns","kind","stream","data"}` per line. |
| `body-NNNN` | Request and response bodies, uploads and fetched files, stored by SHA-256 and deduplicated. |
| manifest | Sealed JSON listing all of the above (see below), stored under its own SHA-256. |

## Public API sketch

```rust
let recorder = Recorder::new(config, Arc::new(sink), Arc::new(observer), env, signer);
let session: SessionRecorder = recorder.start_session(conn.clone()); // Deref<Target = SessionHandle>

// Wire layer: wrap the accepted connection; RecordingIo<S> is itself an rsh_base::Io.
let wire = session.wrap_connection(tcp);                 // or session.wrap(io, StreamSpec { .. })
let wire_handle = wire.handle();                        // Option<StreamHandle>: id, mark_end, set_tls, snapshot
// Clear-text layer: give engines a decorated upgrader (rsh_base::TlsUpgrader).
let upgrader = session.tls_upgrader(farm_upgrader, wire_handle);
session.add_tls_key_log_line("CLIENT_RANDOM <hex> <hex>"); // from the TLS persona's key log

session.record_datagram(peer, local, Direction::Inbound, &bytes);   // datagram protocols
let iface = session.raw_interface(pcapng::LINKTYPE_RAW, "netstack0");
session.record_raw_packet(iface.unwrap(), &ip_packet);             // userspace stack
session.note("response_source", Some(stream_id), &json)?;          // any Serialize
session.store_body(BodyMeta::new(BodyRole::Upload), &bytes).await?;  // or store_body_from(reader), body_writer()
let mut stop = session.stop_signal();                                // fail-closed signal
session.spill().await?;          // optional: write captures so far now (also automatic, see spill)

let done: FinishedSession = session.finish().await?;  // manifest, manifest_json, manifest_sha256
// Err(RecorderError::CaptureLost { finished, lost }): fail-closed, the manifest is stored but
// the artifacts named in `lost` are not. recorder.capture_lost() is true until a later
// session is stored whole.
```

Durable chain heads (`checkpoint` module; `recover_chain_within(store, source, max_walk)`
is `recover_chain` with another walk limit):

```rust
let store: Arc<dyn CheckpointStore> = Arc::new(FileCheckpointStore::new(path, true));
let (chain, report) = recover_chain(&*store, &dir_sink).await?;   // repairs, then saves
let recorder = Recorder::with_checkpoint(config, sink, observer, env, signer, chain, store);
recorder.save_checkpoint().await?;                                // on demand (also automatic)
```

`CheckpointStore::claim()` (default: no claim) is what keeps a store to one recorder.
`ObjectSink::record_chain_head` and `ObjectSource::recorded_heads` (defaults: nothing) are
what recover manifests stored while the checkpoint store was failing; `MemorySink` and
`DirSink` implement both. A sink that wraps another forwards them.

`ManifestChain::observe(head) -> bool` moves a head forward only (a manifest found in storage
that the checkpoint does not know); `ManifestChain::checkpoint() -> ChainCheckpoint`.

Verification: `verify_manifest_json(bytes, &[TrustedKey])`, `verify_manifest`,
`verify_chain(&[SessionManifest], anchor) -> Result<Option<ChainHead>, ChainError>`,
`verify_chain_recovering(&[SessionManifest], anchor) -> Result<RecoveredChain, ChainError>`
(any order; a crash duplicate is reported in `orphans` rather than as a fork),
`verify_artifacts(&manifest, &dyn ObjectSource)`, `manifest_sha256`, `to_canonical_json`.

Retention: `manifest_refs(bytes) -> Result<ManifestRefs, RefsError>` returns the session id
and the digests of the stored artifacts a manifest names, and nothing else of it. It takes at
most `MAX_MANIFEST_BYTES` and `MAX_MANIFEST_ARTIFACTS`, refuses other formats and unknown
fields, does not check the signature, and skips timestamps (`time` 0.3 panics on some of them
in builds with overflow checks).

Lower-level building blocks, all public: `pcapng::PcapngBuffer` (SHB/IDB/EPB/DSB encoder,
sans-IO), `synth::TcpSynth` (lazy per-packet TCP synthesis), `synth::udp_datagram`,
`synth::MergeByTime`, `synth::SynthCursor` (`TcpSynth::cursor`, `TcpSynth::resume`: continue a
conversation over items recorded later), `packet::{tcp_packet, udp_packet, internet_checksum}`,
`sink::{ObjectWriter, rehash}`, `MemorySink`, `DirSink`.

A sink that wants to keep room for captures and manifests overrides
`ObjectSink::begin_body(media_type, from)`: the recorder calls it, and only it, for bodies and
files (bytes a client sent), with the client's address; `begin` serves everything else. A sink
declines an object under its own limits with `StorageError::Refused`, at its start or at any
later step: the body is not stored, the manifest records a `bodies` limit hit, and it is not a
storage failure, so it never stops a fail-closed session. A sink that wraps another forwards
`begin_body`.

## Behaviour

* **Transparency.** `RecordingIo` passes bytes, chunk boundaries, `Pending`, errors and
  shutdown through unchanged. It only records after the inner call returns: a copy into a
  per-stream arena under a short lock. It never waits or applies back-pressure. The one
  deliberate exception is the fail-closed policy (below).
* **Timestamps.** Every chunk carries `Env::monotonic()` (used for ordering) and `Env::now()`
  (shown to analysts). Packet timestamps are the session's wall-clock start plus the
  monotonic offset, so a wall-clock jump cannot reorder packets.
* **Stream end.** A read returning EOF is recorded as the peer's FIN, and a completed
  `poll_shutdown` as the decoy's FIN. `ECONNRESET`/`ECONNABORTED`/`EPIPE` are recorded as a peer
  reset, `TimedOut` as a timeout, other errors as an I/O error. Dropping the wrapper is recorded
  as `dropped`, and a stream still open at finish as `open_at_finish`. The caller can mark a
  timeout or an abort with `StreamHandle::mark_end`; the first end recorded wins.
* **Synthesis.** For each stream: a three-way handshake with the MSS option, then segments of
  at most MSS bytes with correct sequence and acknowledgement numbers, delayed ACKs every N
  segments and at the end of each chunk, PSH on the last segment of a chunk, and IPv4/TCP/UDP
  checksums. FIN or RST follows the recorded end; the `CloseAction` for timeout, error and drop
  is configurable. Each packet carries `epb_flags` direction (inbound means from the peer).
  The interface description and the first SYN's comment state that the headers are
  synthesised. IPv4, IPv6 and IPv4-mapped addresses are supported, as are streams opened by
  the decoy (`Initiator::Decoy`).
* **Limits.** One byte budget per session (`max_session_bytes`) and one for the whole recorder
  (`max_total_bytes`); each chunk costs its length plus `chunk_overhead_bytes`. When a budget is
  exhausted, data recording stops and a `Truncated` item is written. Bytes that are seen but not
  recorded become a `Gap` that advances the TCP sequence space, so analysers show
  "previous segment not captured" instead of joining the two sides of the hole. Each limit hit
  is listed in the manifest and emitted as `LimitHit`. There are also limits on object size,
  bodies, streams, notes, key log, raw packet size and raw interfaces.
* **Failure policy.** `ContinueUnrecorded` (the default, for Replica traffic) reports the
  failure and keeps serving. `FailClosed` (for twins) sets the `StopSignal`, and every wrapped
  stream's next read or write then fails. The manifest lists each failure. A session cannot
  be stopped by the failure of its own *final* write, which comes when it is over; instead,
  when a capture or the manifest cannot be stored then, `finish` returns
  `RecorderError::CaptureLost` (the manifest was stored) or the storage error (it was not),
  and every session started from then on is told to stop at once, until one is stored whole
  (a session that lost spilled content, or a body or file, to a failed write is not).
  The same holds for a session finished in the background because it was dropped.
* **Cancellation.** `finish()` runs in its own task, so cancelling the caller does not interrupt
  it. Dropping a `SessionRecorder` without calling `finish()` finishes the session in the
  background with end reason `cancelled`. Objects become visible only when committed:
  `DirSink` writes to `tmp/` and renames into place, and abandoned uploads are deleted. A
  half-written capture is therefore never listed. With `fsync`, `DirSink` syncs the file before
  the rename, then the directory holding it (and the parent of a newly created prefix
  directory).
* **Spilling.** With `spill.threshold_bytes` set, once that many new bytes are held the session
  synthesises what was recorded so far (up to a common time cut across streams) into capture
  uploads that stay open, then drops the payloads (stream items, counters, gaps and ends stay)
  and gives the bytes back to both budgets. `finish` appends the rest and commits, so a capture
  is still listed only once complete. TCP state carries over between spills (`SynthCursor`): no
  second handshake; at a spill boundary an ACK that the next item could have carried is sent on
  its own. Key-log lines added later go into further Decryption Secrets Blocks; raw interfaces
  declared later get their IDB before their first packet. A failed spill write is a storage
  failure: under `fail_closed` the session must stop. Spilling then stops, the open uploads are
  abandoned, and at finish the captures are rewritten from what is still in memory and marked
  `truncated` when spilled content was lost with them.
* **Bodies at finish.** `finish` refuses new body writers, waits up to `body_finish_wait_ms` for
  open ones, and lists those still open in `bodies_in_progress` (name, role, stream, label,
  media type, start, bytes offered so far). Such a body may still complete afterwards: it is
  then reported by `ArtifactStored` and its writer returns `AlreadyFinished`.
* **Chain checkpoint.** With `Recorder::with_checkpoint`, sealing a manifest saves the
  checkpoint with the manifest's future head as `pending`, stores the manifest, then advances
  the head and saves again. `recover_chain` loads the checkpoint and, for each pending entry
  that follows its head, re-hashes the object store: a stored manifest advances the head, a
  missing one is dropped. The repaired checkpoint is saved. `FileCheckpointStore` replaces its
  file atomically (temporary file, sync, rename, directory sync); files over 16 MiB are refused.
  A failed checkpoint save is a storage failure of the session; the manifest is still stored,
  and the object store is told its head (`record_chain_head`; `DirSink` keeps one head per
  decoy, the latest, under `chain-heads/`). `recover_chain` takes such a head when it is
  newer than the checkpoint's and the stored manifests lead from it back to it, reading at
  most `MAX_CHAIN_WALK` (1,048,576) of them: a head farther than that makes recovery fail
  (`recover_chain_within` takes another limit) rather than start a second branch of the
  decoy's chain. It reads at most `MAX_RECORDED_HEADS` (4096) heads over all decoys; with
  more, it logs a warning and sets `RecoveryReport::heads_unread`.
* **One recorder per checkpoint.** `recover_chain` and `Recorder::with_checkpoint` claim the
  store before reading it. `FileCheckpointStore` holds an exclusive lock on `<file>.lock`,
  which the operating system releases when the process ends, however it ends. A second
  recorder on the same file fails at `recover_chain`; one built without it records every
  save as a storage failure and never writes the file.

## Manifest reference (`rshoney.recorder.session-manifest/1`)

Top-level fields: `format`, `software {name, version}`, `decoy_id`, `session_id`,
`chain {sequence, prev_manifest_sha256}`, `connection` (`ConnInfo`), `started_at`,
`finished_at` (RFC 3339 with nanoseconds, UTC), `end_reason` (`finished` or `cancelled`),
`streams[]`, `datagram_flows[]`, `raw_interfaces[]`, `artifacts[]`,
`limits {configured, hit[]}`, `storage_failures[]`, `key_log_lines_rejected`,
`bodies_in_progress[]` (only when non-empty, so earlier manifests are unchanged), and
`seal {algorithm: "ed25519", key_id, public_key, signature}`.

* `streams[]`: `id`, `layer`, `parent`, `initiator`, `label`, `peer`, `local`, `transport`,
  `tls`, `opened_at`, `last_activity_at`, `end`, `end_detail`, `bytes_seen`,
  `bytes_recorded`, `truncated`.
* `artifacts[]`: `name`, `kind` (tagged `packet_capture`, `tls_key_log`, `notes` or `body`),
  `media_type`, `sha256`, `size`, `first_at`, `last_at`, `truncated`.

**Canonical form.** JSON with object keys sorted by UTF-16 code units, no whitespace, and
strings escaped as in RFC 8785. Numbers must be integers; the manifest contains no floats.

**Seal.** Ed25519 over `"rshoney.recorder.session-manifest/1\0" || canonical(manifest
without "seal")`. Verification works on the stored JSON, so changing any value, adding a
field or removing the seal makes it fail.

**Chain.** Each decoy has its own sequence starting at 0. Each manifest records the SHA-256 of
the previous manifest's canonical form (seal included). Sealing and storing for one decoy are
serialised. A sequence gap or a broken link shows deletion, replacement or reordering.
`verify_chain_recovering` tells a crash duplicate (same sequence and predecessor as a chain
member, nothing follows it; the head is the continued one, or else the one that finished
last) from a fork (`ChainError::Fork`: both continued, or a link to a manifest outside the
chain).

## Configuration reference (`RecorderConfig`, serde, unknown fields rejected)

`limits` (`RecordingLimits`): `max_session_bytes` 32 MiB, `max_total_bytes` 1 GiB,
`chunk_overhead_bytes` 128, `max_object_bytes` 256 MiB, `max_bodies_per_session` 4096,
`max_streams_per_session` 64, `max_notes_bytes` 1 MiB, `max_key_log_bytes` 64 KiB,
`max_key_log_line` 1024, `max_raw_packet_bytes` 262144, `max_raw_interfaces` 8.

`failure_policy`: `continue_unrecorded` or `fail_closed`.

`synthesis`: `mss_ipv4` 1460, `mss_ipv6` 1440, `window` 65535, `ttl` 64,
`ack_every_segments` 2, `on_timeout` `fin`, `on_error` `rst`, `on_drop` `fin`.

`upload_chunk_bytes`: 64 KiB.

`spill`: `threshold_bytes` 0 (never: captures are written at finish).

`body_finish_wait_ms`: 0 (do not wait for open body writers).

None of these values is visible to the attacker, because the recorder never changes the
bytes on the wire. They are still data rather than constants, and the limits in force are
copied into every manifest.

## Verified against real systems, and what is not

Verified:

* **Wireshark `tshark` (Debian trixie package, Docker; `tests/tshark/Dockerfile`).** It
  follows the synthesised TCP stream and returns the original bytes in both directions, and
  with IP and TCP checksum validation on reports no TCP/IP expert warnings. It also reads an
  IPv6 session whose capture was spilled, the UDP conversation and caller-supplied raw
  packets, and the decoded companion `inflated.pcapng` (it names the IMAP commands of the
  decompressed stream).
* **Embedded key log.** Over a real TLS 1.3 session (rustls), tshark decrypts the wire capture
  using only the embedded DSB. With the DSB removed, it decrypts nothing.
  `cargo test --test tshark` runs these checks when the image is present
  (`docker build -t rsh-recorder-tshark:1 crates/rsh-recorder/tests/tshark`) and prints
  `SKIPPED` when it is not.
* **Decoded companions.** `tests/inflate.rs` replays a captured IMAP `COMPRESS=DEFLATE`
  session between mbsync and Dovecot 2.4.1 (`tests/fixtures/captured-dovecot-2.4.1-compress`)
  and compares the companion byte for byte with what Dovecot logged above its compression,
  with and without spilling; a zlib stream made by zlib 1.3
  (`tests/fixtures/zlib-1.3-stream`); cut, corrupt and over-expanding input; and marks that
  arrive late.
* **Durability.** `tests/durability.rs` fails the final writes of fail-closed and
  continue-unrecorded sessions and a spill, finishes with a body still being written,
  restarts after a checkpoint outage (memory and directory sinks), refuses to fork a chain
  whose newer head is past the walk limit, and holds a checkpoint from a second process that
  is then killed.
* **Independent parsers.** `pcap-parser` checks the PCAPNG block structure. `etherparse` checks
  IPv4 header, TCP and UDP checksums and lengths. Sequence continuity is checked in every test.

Assumed, not verified:

* Synthesised headers are not observed headers. TTL, window, IP id, ISNs, MSS and the pure-ACK
  pattern are plausible values; the capture says so in the interface description and in
  packet comments.
* How an unobserved end maps to packets (timeout and drop become a decoy FIN, other errors a
  decoy RST) follows usual OS behaviour on `close()`. It is configurable and annotated in the
  capture.
* Other analysers (Zeek, NetworkMiner, Arkime) were not tested. DSB support differs between
  them; `keylog.txt` is the fallback.

## Known gaps and follow-ups

* Without spilling (the default), captures are written when the session finishes and recorded
  material stays in memory, bounded by the budgets above. Arena slack can make real memory use
  up to about twice the accounted bytes. With spilling, the per-item overhead of spilled stream
  items (`chunk_overhead_bytes` each) stays accounted. Notes and the key log are spilled too
  (`notes.jsonl` and `keylog.txt` are uploaded as they grow) and leave memory once written;
  their caps (`max_notes_bytes`, `max_key_log_bytes`) still bound the totals. Key-log lines
  are released only once the wire capture (and the raw capture, when the session declared a
  raw interface) embeds them; a raw capture begun after a release embeds only the lines
  still held, while `keylog.txt` is always complete.
* Decoded companions (`StreamHandle::inflate_from`, `inflated.pcapng`): raw DEFLATE and zlib
  only, for in-band compression the recorder sees in clear (IMAP `COMPRESS=DEFLATE`). SSH
  `zlib@openssh.com` is out of scope (the recorder sees ciphertext). Decoding stops at a
  recording gap inside the compressed region, at `inflate.max_output_bytes` per direction, at
  `inflate.max_ratio` (plus 1 MiB of slack), on corrupt input, and when a mark arrives after a
  spill already wrote the bytes it designates (`late_mark`); the manifest's `inflated`
  records say which. The companion's timestamps are those of the compressed chunks.
* Fail-closed after a lost final write is a latch for the whole recorder, released by the next
  session stored whole. With a sink that stores manifests and refuses captures, a session can
  release it and the next one set it again.
* Spill and body waits use tokio timers and the runtime handle of the recording task; outside a
  tokio runtime spilling does not start.
* A spill that fails abandons the captures that earlier spills had filled: their content is lost
  (the manifest lists the failure and marks the capture `truncated`).
* Signing-key management (rotation, distribution of `TrustedKey`s) belongs to the integrating
  crate.
* A manifest stored while the checkpoint store was failing is found again only through a sink
  that keeps recorded heads. Otherwise the integrator can list manifests and call
  `ManifestChain::observe`; `verify_chain_recovering` reads such a chain without reporting a
  fork.
* No transaction events (FR-20 "decoded transactions"): those come from the protocol engines.
  This crate passes them through as notes.
* Spilling is covered by the tshark and companion tests; of its own failure paths, only a
  failed capture write is tested. The directory syncs have no dedicated test.
