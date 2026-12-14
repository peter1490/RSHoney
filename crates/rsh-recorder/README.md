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

let done: FinishedSession = session.finish().await?;  // manifest, manifest_json, manifest_sha256
```

Verification: `verify_manifest_json(bytes, &[TrustedKey])`, `verify_manifest`,
`verify_chain(&[SessionManifest], anchor) -> Result<Option<ChainHead>, ChainError>`,
`verify_artifacts(&manifest, &dyn ObjectSource)`, `manifest_sha256`, `to_canonical_json`.

Lower-level building blocks, all public: `pcapng::PcapngBuffer` (SHB/IDB/EPB/DSB encoder,
sans-IO), `synth::TcpSynth` (lazy per-packet TCP synthesis), `synth::udp_datagram`,
`synth::MergeByTime`, `packet::{tcp_packet, udp_packet, internet_checksum}`,
`sink::{ObjectWriter, rehash}`, `MemorySink`, `DirSink`.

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
  stream's next read or write then fails. The manifest lists each failure.
* **Cancellation.** `finish()` runs in its own task, so cancelling the caller does not interrupt
  it. Dropping a `SessionRecorder` without calling `finish()` finishes the session in the
  background with end reason `cancelled`. Objects become visible only when committed:
  `DirSink` writes to `tmp/` and renames into place, and abandoned uploads are deleted. A
  half-written capture is therefore never listed.

## Manifest reference (`rshoney.recorder.session-manifest/1`)

Top-level fields: `format`, `software {name, version}`, `decoy_id`, `session_id`,
`chain {sequence, prev_manifest_sha256}`, `connection` (`ConnInfo`), `started_at`,
`finished_at` (RFC 3339 with nanoseconds, UTC), `end_reason` (`finished` or `cancelled`),
`streams[]`, `datagram_flows[]`, `raw_interfaces[]`, `artifacts[]`,
`limits {configured, hit[]}`, `storage_failures[]`, `key_log_lines_rejected`, and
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

## Configuration reference (`RecorderConfig`, serde, unknown fields rejected)

`limits` (`RecordingLimits`): `max_session_bytes` 32 MiB, `max_total_bytes` 1 GiB,
`chunk_overhead_bytes` 128, `max_object_bytes` 256 MiB, `max_bodies_per_session` 4096,
`max_streams_per_session` 64, `max_notes_bytes` 1 MiB, `max_key_log_bytes` 64 KiB,
`max_key_log_line` 1024, `max_raw_packet_bytes` 262144, `max_raw_interfaces` 8.

`failure_policy`: `continue_unrecorded` or `fail_closed`.

`synthesis`: `mss_ipv4` 1460, `mss_ipv6` 1440, `window` 65535, `ttl` 64,
`ack_every_segments` 2, `on_timeout` `fin`, `on_error` `rst`, `on_drop` `fin`.

`upload_chunk_bytes`: 64 KiB.

None of these values is visible to the attacker, because the recorder never changes the
bytes on the wire. They are still data rather than constants, and the limits in force are
copied into every manifest.

## Verified against real systems, and what is not

Verified:

* **Wireshark `tshark` (Alpine 3.21 package, Docker).** It follows the synthesised TCP
  stream and returns the original bytes in both directions. With IP and TCP checksum
  validation on, it reports no TCP/IP expert warnings.
* **Embedded key log.** Over a real TLS 1.3 session (rustls), tshark decrypts the wire capture
  using only the embedded DSB. With the DSB removed, it decrypts nothing.
  Run these checks with `cargo test --test tshark -- --ignored`.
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

* Captures are written when the session finishes. Until then, recorded material stays in
  memory, bounded by the budgets above. Arena slack can make real memory use up to about twice
  the accounted bytes. Spilling captures incrementally to the sink is a follow-up. For the same
  reason, fail-closed covers storage failures during the session (bodies) but cannot stop a
  session because the *final* capture write failed.
* A body still being written when `finish` runs is stored and reported (`ArtifactStored`), but
  it is not listed in the manifest (`RecorderError::AlreadyFinished`).
* Signing-key management (rotation, distribution of `TrustedKey`s) and checkpointing chain heads
  outside the object store (needed to detect deletion of the *latest* manifests) belong to the
  integrating crate (`ManifestChain::heads`, `with_heads`).
* If the runtime shuts down between storing a manifest and advancing the chain head, the next
  manifest reuses the sequence number. `verify_chain` would report it as a fork.
* No transaction events (FR-20 "decoded transactions"): those come from the protocol engines.
  This crate passes them through as notes.
* `DirSink` does not fsync the directory after the rename.
