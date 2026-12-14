# rsh-http2

Data-driven HTTP/2 server engine for RSHoney decoys (fidelity layer L4, docs/03 §2).

General-purpose HTTP/2 libraries hide what differs between servers: which SETTINGS are sent
and in which order, the initial WINDOW_UPDATE, HPACK choices, DATA sizing, the reaction to
each protocol error. Here every one of those comes from an `H2Persona` (serde), so a decoy can
speak HTTP/2 like a specific product. Framing and HPACK (encoder **and** decoder) are
implemented in this crate; no HTTP/2 library is used at runtime.

## Public API

```rust
pub async fn serve_connection(
    io: impl rsh_base::Io,
    conn: rsh_base::ConnInfo,          // conn.tls = Some(..) disables cleartext rules
    persona: Arc<H2Persona>,
    handler: Arc<dyn H2Handler>,
    env: Arc<dyn rsh_base::Env>,
) -> Result<H2Summary, H2Error>;       // Err only for an invalid persona

pub trait H2Handler: Send + Sync + 'static {
    fn handle<'a>(&'a self, conn: &'a ConnInfo, request: H2Request) -> BoxFuture<'a, ResponsePlan>;
    fn on_event(&self, conn: &ConnInfo, event: &H2Event) {}   // telemetry, must not block
}
```

* `H2Request`: `stream_id`, `fields` (pseudo-headers and headers **in wire order**, raw bytes,
  each with its HPACK representation, index and Huffman flags), `body`, `trailers`,
  `meta: StreamMeta` (priority, HEADERS flags, frame counts, block size, truncation flags,
  `upgraded`), `anomalies` (request-level violations the persona chose to deliver).
* `ResponsePlan`: `Respond(Response)` | `Reset { code, delay_ms }` |
  `Goaway { code, debug, delay_ms }` | `Close { delay_ms }` | `NoResponse`.
  `Response`: `status`, ordered `headers`, `body`, `framing` (`PolicyDefault` or explicit
  `Sizes([..])` of DATA payloads), `trailers`, `delay_ms`, `data_delay_ms`,
  `trailers_delay_ms`, `end` (`EndStream` | `Reset{code}` | `Goaway{code,debug}` | `Close` |
  `KeepOpen`).
* `H2Event` (serde): `Entry`, `Http1Request` (raw head), `ClientFingerprint`,
  `ClientSettings`, `StreamReset`, `ClientGoaway`, `Anomaly { violation, stream_id, detail,
  reaction }`, `UnknownFrame`, `Credential` (HTTP Basic, as `rsh_base::CapturedCredential`).
* `ClientFingerprint`: first SETTINGS in order (or `HTTP2-Settings` of an h2c upgrade),
  connection WINDOW_UPDATE, PRIORITY frames, frame types before the first request, first
  HEADERS flags and priority, pseudo-header order, header order, per-field HPACK
  representation and Huffman use, raw first header block; `akamai_text()` renders it in the
  style of the Akamai passive fingerprint.
* `H2Summary` (serde): entry mode, byte/frame counters, streams, requests, resets, GOAWAYs
  sent/received, violations, fingerprint, `peak_buffered_bytes`, `close` reason.
* Building blocks: `frame` (codec, `ErrorCode`, `SettingId`), `hpack` (`Encoder`, `Decoder`,
  `huffman`, tables), `http1` (preface/HTTP-1 sniffing, h2c upgrade recognition).

The caller records the raw stream by wrapping `io`; the engine does not duplicate it.

## Persona reference (`H2Persona`, all sections required, unknown keys rejected)

| Section | Fields | Drives |
|---|---|---|
| `label` | free text | provenance of the persona |
| `preface` | `timing` (`on_connect`, `after_client_preface`, `after_client_settings`), `settings` (ordered `{id, value}`; ids by name or number, duplicates and unknown ids allowed), `then` (`window_update{increment}`, `ping{opaque}`) | the server connection preface, byte for byte |
| `settings_ack` | `send`, `delay_ms`, `before_server_preface` | ACK timing and its position relative to the preface |
| `hpack` | `max_table_size`, `size_update` (`on_change`, `first_block_and_on_change`, `never`), `huffman` (`always`, `never`, `shorter`, `shorter_or_equal`), `default_literal` (`incremental_indexing`, `without_indexing`, `never_indexed`), `static_exact`, `static_name`, `dynamic_exact`, `dynamic_name`, `prefer` (`static`, `dynamic`), `max_entry_size`, `rules[] {name, literal?, huffman?, indexed?, name_ref?}` | every byte of response header blocks |
| `response_headers` | `pseudo_placement` (`first`, `last`), `name_case` (`lowercase`, `preserve`), `max_fragment_size` | `:status` placement, casing, HEADERS/CONTINUATION split |
| `data` | `max_frame_size`, `end_stream` (`on_last_data`, `separate_empty_frame`), `empty_body` (`end_stream_on_headers`, `empty_data_frame`), `padding`, `split_to_window`, `scheduling` (`round_robin`, `sequential`) | DATA framing and interleaving |
| `flow_control` | `connection`, `stream`: `{mode: never}`, `{mode: every_frame}`, `{mode: threshold, bytes}` | WINDOW_UPDATEs for received DATA |
| `ping` | `respond`, `delay_ms` | PING ACKs |
| `goaway` | `last_stream` (`highest_processed`, `highest_seen`, `zero`), `linger_ms`, `on_client_goaway` (`close`, `finish_streams`, `reply{code,debug}`) | GOAWAY contents and closing |
| `errors` | `fallback` reaction, `reactions: {violation: reaction}` | the visible reaction to each of the 51 `Violation`s |
| `limits` | concurrent streams, streams per connection, header list size, header block bytes, CONTINUATION frames, request body bytes, HTTP/1 head bytes, rate limits `{max, window_ms}` for rapid reset, SETTINGS, PING, PRIORITY, WINDOW_UPDATE, empty frames, provoked resets; pending control frames; telemetry items | abuse bounds (CVE-2023-44487, CVE-2019-9512/9513/9514/9515/9518, CONTINUATION floods) |
| `timeouts` | `preface_ms`, `idle_ms`, `send_stall_ms`, `write_ms`, `lifetime_ms` | bounded time |
| `cleartext` | `prior_knowledge`, `h2c_upgrade: {response: raw 101 bytes}` or absent | h2c behaviour |
| `http1_on_h2_endpoint` | `close`, `respond{raw}`, `goaway{code,debug}` | answer to an HTTP/1 request that is not upgraded |

Reactions: `rfc` (what RFC 9113 prescribes, see `Violation::rfc_default`; the `fallback`
where it prescribes nothing), `goaway{code, debug}`, `rst_stream{code}` (GOAWAY with that code
when no stream is concerned), `close`, `ignore` (drop the offending frame; still counted for
flow control and HPACK), `deliver` (request-level violations: hand the request to the handler
with the anomaly listed). Fatal conditions (HPACK state lost, framing lost, timeouts) close
the connection after a non-terminal reaction.

Example personas: `tests/fixtures/illustrative-alpha.yaml`, `illustrative-beta.yaml`.
**Both are UNVERIFIED — written for tests, not captured from any product.**

## Verified against real systems

* RFC 7541 Appendix C.1, C.3, C.4, C.5, C.6 vectors (integers, requests and responses, with
  and without Huffman, dynamic-table eviction) pass for decoder and encoder.
* Huffman table generated from the RFC 7541 Appendix B data and checked to be canonical;
  persona byte-stability vectors cross-checked with an independent Python encoder.
* Interoperability: `/usr/bin/curl --http2-prior-knowledge` (nghttp2 1.69) and
  `curl --http2` (h2c upgrade) on ephemeral TCP ports; the `h2` 0.4.21 client (GET, 300 KB
  response, 200 KB upload, trailers, concurrent streams) with both personas.

## Not verified (assumptions)

* No persona has been compiled from a real product; the fixtures are illustrative only.
* Which error a server reports first when a frame is wrong in two ways (stream identifier is
  checked before length) is an engine choice, not a persona field.
* Effective local settings apply immediately (the client is allowed the default 65 535-byte
  window until it acknowledges a smaller one).
* The Akamai-style text format is our own rendering.

## Known gaps

* No SETTINGS acknowledgement timeout (`SETTINGS_TIMEOUT`).
* Requests are delivered complete (body buffered up to the limit); no streaming bodies or
  extended CONNECT tunnels; no server push.
* PRIORITY/PRIORITY_UPDATE are recorded, not used for scheduling.
* Response write scheduling has two modes only; segment (flush) boundaries are not a persona
  field.
* Delays and timeouts use the tokio timer (`rsh_base::Env` has no sleep); clock reads and
  rate windows use `Env::monotonic`.
* `Anomaly` events are emitted per offending frame (count proportional to input).

## Tests

```
cd crates/rsh-http2
cargo test                                   # unit, behaviour, interop, preface, proptest
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

curl tests skip (with a message) when `/usr/bin/curl` lacks HTTP2 support.
