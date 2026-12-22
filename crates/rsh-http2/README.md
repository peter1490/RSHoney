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
    // Optional: hand a request with a body over before the body (default false).
    fn stream_request(&self, conn: &ConnInfo, request: &H2Request) -> bool { false }
    // Optional: answer such a request (default: collect the body, then `handle`).
    fn handle_stream<'a>(&'a self, conn: &'a ConnInfo, stream: StreamingRequest)
        -> BoxFuture<'a, ResponsePlan>;
}

// StreamingRequest { request, body: RequestBodyStream, writer: ResponseWriter }
impl RequestBodyStream {
    pub async fn next(&mut self) -> Option<BodyChunk>;   // Data(bytes) | Trailers(fields) | End
    pub async fn collect(self, max: usize) -> CollectedBody;
}
impl ResponseWriter {
    pub fn headers(&self, status: u16, headers: Vec<ResponseField>, end_stream: bool) -> Result<(), WriterClosed>;
    pub async fn data(&self, data: Bytes, end_stream: bool) -> Result<(), WriterClosed>;
    pub fn trailers(&self, fields: Vec<ResponseField>) -> Result<(), WriterClosed>;
    pub fn reset(&self, code: ErrorCode) -> Result<(), WriterClosed>;
    pub fn promise(&self, promise: PushPromiseSpec) -> Result<(), WriterClosed>;  // server push
}

// A promise a handler adds: PushPromiseSpec::get(path).header(name, value), method GET|HEAD.

// The HTTP/1-shaped view of a request (method, target, version, ordered headers with the
// pseudo-headers kept or dropped, `host` from `:authority`, body, violation names).
pub fn h1_request_view(req: &H2Request) -> H1RequestView;
pub fn h1_request_view_with(req: &H2Request, opts: &H1ViewOptions) -> H1RequestView;
```

Streamed bodies stay under flow control: DATA bytes are credited back (WINDOW_UPDATE per
`flow_control`) only when `next()` returns them, so memory is bounded by the windows. A
response writer queues at most `limits.max_queued_response_bytes` per stream; `data()` waits
beyond that. CONNECT tunnels and RFC 8441 extended CONNECT (`:protocol`) use this path.

* `H2Request`: `stream_id`, `fields` (pseudo-headers and headers **in wire order**, raw bytes,
  each with its HPACK representation, index and Huffman flags), `body`, `trailers`,
  `meta: StreamMeta` (priority, HEADERS flags, frame counts, block size, truncation flags,
  `upgraded`, `body_streamed`, `pushed_from`), `anomalies` (request-level violations the persona chose to
  deliver).
* `ResponsePlan`: `Respond(Response)` | `Reset { code, delay_ms }` |
  `Goaway { code, debug, delay_ms }` | `Close { delay_ms }` | `NoResponse`.
  `Response`: `status`, ordered `headers`, `body`, `framing` (`PolicyDefault` or explicit
  `Sizes([..])` of DATA payloads), `trailers`, `delay_ms`, `data_delay_ms`,
  `trailers_delay_ms`, `end` (`EndStream` | `Reset{code}` | `Goaway{code,debug}` | `Close` |
  `KeepOpen`), `promises` (`Response::promise`: requests to push after those of the persona's
  rules).
* `H2Event` (serde): `Entry`, `Http1Request` (raw head), `ClientFingerprint`,
  `ClientSettings`, `StreamReset`, `ClientGoaway`, `Anomaly { violation, stream_id, detail,
  reaction }` (at most `limits.max_anomaly_events_per_kind` per violation kind), `UnknownFrame`,
  `Credential` (HTTP Basic, as `rsh_base::CapturedCredential`), `AnomaliesSuppressed {
  violation, count }` (once per kind at the end, for the occurrences not emitted),
  `PushPromised { stream_id, promised_stream_id, method, path }`.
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
| `data` | `max_frame_size`, `end_stream` (`on_last_data`, `separate_empty_frame`), `empty_body` (`end_stream_on_headers`, `empty_data_frame`), `padding`, `split_to_window`, `scheduling` (`round_robin`, `sequential`), `flush` (`batch`, `after_headers`, `per_frame`; default `batch`), `priority` (`ignore`, `rfc7540`, `rfc9218`; default `ignore`), `priority_share` (`order`, `proportional`; default `order`) | DATA framing, interleaving, transport write boundaries, priority order and bandwidth sharing |
| `flow_control` | `connection`, `stream`: `{mode: never}`, `{mode: every_frame}`, `{mode: threshold, bytes}` | WINDOW_UPDATEs for received DATA |
| `ping` | `respond`, `delay_ms` | PING ACKs |
| `goaway` | `last_stream` (`highest_processed`, `highest_seen`, `zero`), `linger_ms`, `on_client_goaway` (`close`, `finish_streams`, `reply{code,debug}`) | GOAWAY contents and closing |
| `errors` | `fallback` reaction, `reactions: {violation: reaction}` | the visible reaction to each of the 53 `Violation`s |
| `limits` | concurrent streams, streams per connection, header list size, header block bytes, CONTINUATION frames, request body bytes, HTTP/1 head bytes, rate limits `{max, window_ms}` for rapid reset, SETTINGS, PING, PRIORITY, WINDOW_UPDATE, empty frames, provoked resets; pending control frames; telemetry items; `max_anomaly_events_per_kind` (default 32); `max_queued_response_bytes` (default 65536) | abuse bounds (CVE-2023-44487, CVE-2019-9512/9513/9514/9515/9518, CONTINUATION floods) |
| `timeouts` | `preface_ms`, `idle_ms`, `send_stall_ms`, `write_ms`, `lifetime_ms`, `settings_ack_ms` (optional; `settings_timeout` violation) | bounded time |
| `cleartext` | `prior_knowledge`, `h2c_upgrade: {response: raw 101 bytes}` or absent | h2c behaviour |
| `http1_on_h2_endpoint` | `close`, `respond{raw}`, `goaway{code,debug}` | answer to an HTTP/1 request that is not upgraded |
| `connect` (optional) | `check_protocol` (default `false`) | `:protocol` allowed only on CONNECT once `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` is advertised (`protocol_not_enabled`) |
| `push` (optional, default absent: never push) | `placement` (`before_headers`, `after_headers`), `pseudo_order` (permutation of `:method :scheme :authority :path`), `copy_headers`, `max_per_response`, `max_per_connection`, `urgency` (default 3), `incremental` (default `false`), `rules[] {path (exact or `prefix*`), method (default GET), statuses (default [200]), promises[] {path, method (GET or HEAD), headers[] {name, value}}}` | server push: which responses carry PUSH_PROMISE, the promised request block, the frame position |

`priority_share: proportional` (with `priority` other than `ignore`; `scheduling` is then not
used) serves one frame at a time to the eligible stream with the smallest virtual time, which
advances by the bytes written divided by the weight. `rfc7540`: a stream is eligible when no
ancestor with a response under way can progress; weights are the RFC 7540 weights (pushed
streams depend on their associated stream with weight 16). The dependency tree follows §5.3:
the exclusive flag adopts the parent's other children, a stream moved under its own dependant
first gives it its old parent, and the children of a closed stream move to its parent.
`rfc9218`: only the lowest urgency that can progress is served; within it the incremental
streams share equally, together with the lowest-numbered non-incremental stream, served alone
before the next.

With `priority: rfc9218`, PRIORITY_UPDATE replaces all parameters (an absent one takes its
default). One for a stream not yet open is kept, the latest per stream, and beats the
request's `priority` field; open streams and kept ones together stay within the
`SETTINGS_MAX_CONCURRENT_STREAMS` the persona's preface advertises (RFC 9218 §7.1; without
one, `limits.max_concurrent_streams`). Parameters on a value (`u=1;x`) are ignored. Past that, for stream 0, for a push stream not yet
promised, or on a stream other than 0, it is a `PROTOCOL_ERROR` (persona reactions
`frame_on_idle_stream`, `stream_id_required`, `stream_id_forbidden`).

Push: the first rule matching the request's `:method`, `:path` and the response status gives
the promises, followed by the handler's (`Response::promises`, `ResponseWriter::promise`;
a promise that is not `GET`/`HEAD` of an origin-form path is left out, and without a `push`
section nothing is pushed). PUSH_PROMISE frames are written just before (or after) the
response HEADERS (a writer's where it calls `promise`);
the promised stream id is taken when the frame is written, so ids increase on the wire. A
promise is not sent while the client's `SETTINGS_ENABLE_PUSH` is 0, after a GOAWAY in either
direction, when the associated stream is already ended, or when the pushed streams not yet
closed reach the client's `SETTINGS_MAX_CONCURRENT_STREAMS` (or `limits.max_concurrent_streams`).
The promised request (`:scheme` and `:authority` of the associated request, `copy_headers`,
then the promise's `headers`) goes to `H2Handler::handle` with `meta.pushed_from` set, and its
answer is written on the promised stream; `H2Event::PushPromised` reports each promise and
`H2Summary::pushes_promised` counts them. A client RST_STREAM on a promised stream cancels it
(no rapid-reset accounting).

Reactions: `rfc` (what RFC 9113 prescribes, see `Violation::rfc_default`; the `fallback`
where it prescribes nothing), `goaway{code, debug}`, `rst_stream{code}` (GOAWAY with that code
when no stream is concerned), `close`, `ignore` (drop the offending frame; still counted for
flow control and HPACK), `deliver` (request-level violations: hand the request to the handler
with the anomaly listed). Fatal conditions (HPACK state lost, framing lost, timeouts) close
the connection after a non-terminal reaction.

Example personas: `tests/fixtures/illustrative-alpha.yaml`, `illustrative-beta.yaml`.
**Both are UNVERIFIED — written for tests, not captured from any product.**

## Verified against real systems

* RFC 9113 §8.8.1 to §8.8.4 message examples as frame sequences.
* RFC 7541 Appendix C.1, C.3, C.4, C.5, C.6 vectors (integers, requests and responses, with
  and without Huffman, dynamic-table eviction) pass for decoder and encoder.
* Huffman table generated from the RFC 7541 Appendix B data and checked to be canonical;
  persona byte-stability vectors cross-checked with an independent Python encoder.
* Interoperability: `/usr/bin/curl --http2-prior-knowledge` and `curl --http2` (h2c
  upgrade) on ephemeral TCP ports (curl 8.5.0, nghttp2 1.59.0), which also refuses pushes
  (`SETTINGS_ENABLE_PUSH = 0`) and gets none; the `h2` 0.4.21 client (GET, 300 KB response,
  200 KB upload, trailers, concurrent streams) with both personas and with proportional
  sharing in both priority modes, and receiving pushed responses.
* Push, proportional sharing (weights, exclusive flag, reprioritisation, closed parents,
  urgency, incremental) and PRIORITY_UPDATE are tested with a frame-level client against
  RFC 9113 §8.4, RFC 7540 §5.3 and RFC 9218 §4 and §7 (`tests/priority_push.rs`).
* Limits under abuse: rapid reset, CONTINUATION, SETTINGS, PING, PRIORITY, WINDOW_UPDATE,
  empty-frame and provoked-reset floods, resets of an already closed stream (rate-limited by
  `limits.reset_flood`) and repeated GOAWAYs (events capped at
  `limits.max_telemetry_items`; `H2Summary::client_goaways` counts them all), frames and
  lingering input that are always ready against
  `lifetime_ms`, a header block of 16 000 table references, a window
  that stays closed (`tests/hostile.rs`, `tests/behaviour.rs`, proptest).

## Not verified (assumptions)

* No persona has been compiled from a real product; the fixtures are illustrative only.
* Which error a server reports first when a frame is wrong in two ways (stream identifier is
  checked before length) is an engine choice, not a persona field.
* Effective local settings apply immediately (the client is allowed the default 65 535-byte
  window until it acknowledges a smaller one).
* The Akamai-style text format is our own rendering.

## Known gaps

* Push and scheduling are not checked against a real server, and no persona captures a
  product's choices. No `Link: rel=preload` reading; a streaming handler that answers with
  its writer gets no promises from the persona's rules (only those it makes itself);
  promised requests are always `GET`/`HEAD` without a body.
* `priority_share: order` (the default) still only orders the streams of each turn and
  ignores the exclusive flag. Under `proportional`, the tree holds open streams only (a
  PRIORITY frame for an idle stream, used by some clients to build groups, is not kept),
  weights are flat among the streams served rather than divided level by level, a closed
  stream's weight is not redistributed, and the cost of a frame is its encoded size.
* A streaming handler that writes after ending its stream, or uses the writer and also
  returns `Respond`, produces what it asked for; the engine does not police it.
* Delays and timeouts use the tokio timer (`rsh_base::Env` has no sleep); clock reads and
  rate windows use `Env::monotonic`.

## Tests

```
cd crates/rsh-http2
cargo test                                   # unit, behaviour, interop, preface, proptest
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

curl tests skip (with a message) when `/usr/bin/curl` lacks HTTP2 support.
