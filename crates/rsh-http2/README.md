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
  `Credential` (HTTP Basic, as `rsh_base::CapturedCredential`), `RequestRefused {
  stream_id, violation, status, fields }` (a request the engine answered itself, see the
  `respond` reaction: the handler never sees it, so its fields are recorded here),
  `AnomaliesSuppressed {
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

## Persona reference (`H2Persona`, unknown keys rejected)

The sections without "(optional)" are required. Every field in the second table is optional
and off by default, so a persona written before it loads unchanged.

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
| `errors` | `fallback` reaction, `reactions: {violation: reaction}` | the visible reaction to each of the 75 `Violation`s |
| `limits` | concurrent streams, streams per connection, header list size, header block bytes, CONTINUATION frames, request body bytes, HTTP/1 head bytes, rate limits `{max, window_ms}` for rapid reset, SETTINGS, PING, PRIORITY, WINDOW_UPDATE, empty frames, provoked resets; pending control frames; telemetry items; `max_anomaly_events_per_kind` (default 32); `max_queued_response_bytes` (default 65536) | abuse bounds (CVE-2023-44487, CVE-2019-9512/9513/9514/9515/9518, CONTINUATION floods) |
| `timeouts` | `preface_ms`, `idle_ms`, `send_stall_ms`, `write_ms`, `lifetime_ms`, `settings_ack_ms` (optional; `settings_timeout` violation) | bounded time |
| `cleartext` | `prior_knowledge`, `h2c_upgrade: {response: raw 101 bytes}` or absent | h2c behaviour |
| `http1_on_h2_endpoint` | `close`, `respond{raw}`, `goaway{code,debug}` | answer to an HTTP/1 request that is not upgraded |
| `connect` (optional) | `check_protocol` (default `false`) | `:protocol` allowed only on CONNECT once `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` is advertised (`protocol_not_enabled`) |
| `push` (optional, default absent: never push) | `placement` (`before_headers`, `after_headers`), `pseudo_order` (permutation of `:method :scheme :authority :path`), `copy_headers`, `max_per_response`, `max_per_connection`, `urgency` (default 3), `incremental` (default `false`), `rules[] {path (exact or `prefix*`), method (default GET), statuses (default [200]), promises[] {path, method (GET or HEAD), headers[] {name, value}}}` | server push: which responses carry PUSH_PROMISE, the promised request block, the frame position |

Options a capture showed to be needed:

| Field | Values | Drives |
|---|---|---|
| `decoder` | `allow_long_huffman_padding`, `allow_late_size_update` | where the HPACK decoder is more lenient than RFC 7541 |
| `request_checks` | `method_uppercase`, `method_token`, `path_origin_form`, `options_asterisk`, `require_authority`, `authority_token`, `host_matches_authority`, `scheme_http_or_https` | request values some servers refuse (violations `invalid_method`, `invalid_path`, `missing_authority`, `invalid_authority`, `host_mismatch`, `invalid_scheme`) |
| `preface.join_pending_input` | bool | client bytes already received are read before the preface is written, so the preface and the answers leave in one write |
| `preface.reject_mismatch` | bool | over TLS, bytes that are not the client preface are a bad preface at once, not an HTTP/1 request |
| `hpack.size_update: on_peer_setting`, `hpack.unindexed_when_too_large` | | when the table size update is sent; how a field larger than the table is written |
| `response_headers.last_fields` | names | fields written after all others, whatever order the handler gave (not on the engine's own refusals) |
| `data.respond_inline` | bool | a response ready at once is written before the next client frame is read |
| `data.read_buffers` | `buffer`, `count` | DATA frames bounded by the buffers a server reads a file into |
| `data.cut_as_written` | bool | frames cut when written, so a small window leaves no short remainder |
| `data.reset_unfinished_request`, `data.reset_joins_response` | error code; bool | RST_STREAM after a response that ends before the request, and whether it shares the response's write |
| `goaway.last_stream: highest_opened`, `highest_within_limit` | | the stream a GOAWAY names |
| `goaway.on_client_goaway: ignore`, `reply_when_idle{code,debug}` | | answer to the client's GOAWAY |
| `goaway.after_streams` | count | GOAWAY(NO_ERROR) once this many requests were accepted on the connection |
| `goaway.on_peer_close`, `goaway.shutdown_on_peer_close` | code; bool | GOAWAY when the client half-closes; whether the transport is then shut down (`close_notify`) |
| `errors.overrides[]` | `violation`, `frame?`, `setting?`, `reaction` | a reaction for one frame type or setting (texts differ between frames) |
| `errors.abrupt_close[]` | violations | the close that follows drops the transport without shutting it down |
| reaction `goaway.followed_by` | error code | a second GOAWAY, last stream 0, in its own write |
| reaction `refuse_streams` | | every further stream is refused, until `limits.max_refused_streams` ends the connection |
| reaction `respond{status, headers, body}` | | the engine answers the request; `{date}` in a header value is the current date |
| `limits` | `max_header_field_bytes`, `max_header_field_bytes_hard`, `max_header_line_bytes`, `max_header_bytes`, `max_header_fields`, `max_header_fields_hard`, `max_path_bytes`, `max_refused_streams`, `priority_flood_per_stream`, `rapid_reset_counts_closed_streams` | request size limits and abuse bounds as servers count them |
| `timeouts.idle_after_request_ms`, `timeouts.header_block_ms` | ms | idle time once a request was made; time to finish a header block |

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
with the anomaly listed), `respond` and `refuse_streams` (above). Fatal conditions (HPACK state lost, framing lost, timeouts) close
the connection after a non-terminal reaction.

Captured personas are in `profiles/h2/` (next section). Example personas for tests:
`tests/fixtures/illustrative-alpha.yaml`, `illustrative-beta.yaml`; **both are UNVERIFIED —
written for tests, not captured from any product.**

## Captured personas and the observation tool

`examples/h2observe` is a frame-level client over TLS with ALPN `h2`, built on this crate's
codec. A probe is a script of writes and waits; what the server does is recorded per TLS
record: frames, SETTINGS in order, each header field with its HPACK representation, index
and Huffman use, DATA sizes, how and when the connection ends. There are 210 probes:
connection start, request and response forms (GET, HEAD, 404, 304, ranges, POST), header
encoding and the dynamic table, flow control, PING, PRIORITY, one probe per protocol error,
limits (streams, header list, stream ids, rapid reset, floods), push, idle and graceful
close. Each probe runs three times; the runs that differ are kept as variants.

```
cd crates/rsh-http2
H=../../profiles/h2/nginx/1.30.9
cargo run --example h2observe -- site <docroot>          # adds the three large files
cargo run --example h2observe -- observe --addr <ip:port> --authority <name> --out obs.json
cargo run --example h2observe -- stability obs.json      # probes whose runs disagree
cargo run --example h2observe -- compare $H/observation.json obs.json   # observed again
cargo run --example h2observe -- compile $H --label nginx/1.30.9   # persona + provenance
cargo run --example h2observe -- check $H [--only ids] [--show]    # check.json
```

The site is `lab/refs/_shared/personas/northwind/site` plus the files `site` writes, all with
one mtime. A profile directory holds `source.yaml` (reference, image digest, date),
`observation.json`, `persona.yaml`, `provenance.json` (for every value, the probes it was
read from, or `assumed: ...`) and `check.json` (the persona served by this engine and
observed by the same tool: what differs).

| Profile | Reference | Probes that differ |
|---|---|---|
| `profiles/h2/nginx/1.30.9` | `nginx:1.30.9-alpine`, TLS port | 1 of 210 |
| `profiles/h2/nginx/1.28.3` | `nginx:1.28.3-alpine`, TLS port | 3 of 210 |
| `profiles/h2/apache-httpd/2.4.72` | `httpd:2.4.72-alpine`, TLS port, `mod_http2` enabled | 1 of 210 |

The Apache reference of the lab does not offer `h2` and its TLS persona offers `http/1.1`
only: the Apache persona is for a deployment that enables HTTP/2, not for a replica of that
reference.

A comparison ignores what a server cannot repeat (dates and times, header block bytes, how
the frames of concurrent streams interleave within a record, multipart boundaries), compares
DATA payloads by digest, allows 2 s on close and frame times, and zeroes the counts of the
two rapid-reset floods (`normalise` in `examples/h2observe/tool/observe.rs`).

## Verified against real systems

* The three captured personas against their captures: `tests/captured.rs` runs every
  probe's script against the engine (TLS over an in-memory pipe, paused clock) with a
  handler that answers with the reference's status, fields and body, and fails on any probe
  that differs and is not listed in the profile's `check.json`. It also checks that
  `persona.yaml` and `provenance.json` are what the compiler makes of `observation.json`,
  that every persona value has a provenance entry, and that a changed persona is noticed.
  This compares the engine with a recording; it does not contact the reference.
* The captures repeat: the three references observed a second time with the same tool
  (one run per probe, `h2observe compare`) behaved as one of the first capture's runs in
  209 (nginx 1.30.9, the other `flood-rapid-reset`), 210 (nginx 1.28.3) and 208 (Apache,
  the others `data-concurrent` and `header-name-8193`) of 210 probes.
* The captured personas serve the `h2` crate and `curl --http2` over TLS (GET, a 200 000
  byte file, HEAD).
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

* The captures were taken from private copies of the lab references (same image,
  configuration, content and certificate) reached directly, not through the lab gateway, on
  one x86_64 host. Times are those of that host; nothing was observed over a network with
  latency or loss.
* Values the probes do not determine are marked `assumed` in `provenance.json`: the flood
  limits for SETTINGS, PING, WINDOW_UPDATE and empty DATA (10 000 were tolerated; the limit
  was not found), the reaction to violations no probe raises, `timeouts.lifetime_ms` and
  `write_ms`, `goaway.linger_ms`, stream-level WINDOW_UPDATE, the order and interleaving of
  concurrent responses, and the engine's own memory bounds.
* Not observed at all: cleartext h2c, anything with the client's `ENABLE_CONNECT_PROTOCOL`,
  server push (none of the three pushed in these configurations), proxying and CGI.
* The response a persona is served with comes from the handler. The status and fields of an
  application's answers (which resources exist, their headers, `range` and conditional
  handling) are the HTTP profile's business, not this persona's.
* Which error a server reports first when a frame is wrong in two ways (stream identifier is
  checked before length) is an engine choice, not a persona field.
* Effective local settings apply immediately (the client is allowed the default 65 535-byte
  window until it acknowledges a smaller one).
* The Akamai-style text format is our own rendering.

## Known gaps

* Differences left in the captured personas (`check.json`):
  * nginx 1.30.9 and 1.28.3, `range-multi`: nginx writes the last DATA frame of a
    multipart response (the last part's content and the closing boundary) in a TLS record of
    its own; the engine puts it with the frame before.
  * nginx 1.28.3, `flood-rapid-reset`, `flood-rapid-reset-1001`: the reference's most common
    run ends with a `close_notify` after its GOAWAY, the engine does not.
    `errors.abrupt_close` is per violation, and the same violation closed without one when
    responses were still held back (`limit-blocked-258`). The reference's own runs disagree
    on these probes (some end with no GOAWAY).
  * Apache 2.4.72, `close-write-early`: for a client that half-closes right after its
    request, the reference's most common run wrote HEADERS, GOAWAY, DATA in one write. The
    engine writes its GOAWAY before or after the whole response, depending on when the
    handler answers. The reference's runs disagree here too (some send only the GOAWAY).
* Probes whose three runs differed are compared with every run seen
  (`h2observe stability`); a run the capture never saw would differ.
* Push and scheduling are not checked against a real server: the three references did not
  push, and their interleaving varies. No `Link: rel=preload` reading; a streaming handler that answers with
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
cargo test                                   # unit, behaviour, interop, preface, captured, proptest
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The curl tests in `tests/interop.rs` skip (with a message) when `/usr/bin/curl` lacks HTTP/2
support, and the curl part of `real_clients_are_served` when `curl` does. No test needs
Docker or the network.
