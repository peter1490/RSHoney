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
`flow_control`) only when `next()` returns them, so memory is bounded by the windows. A part
is what one DATA frame brought, until 32 of them wait for the handler: what arrives after
that is joined into one part. A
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
| `errors` | `fallback` reaction, `reactions: {violation: reaction}` | the visible reaction to each of the 87 `Violation`s |
| `limits` | concurrent streams, streams per connection, header list size, header block bytes, CONTINUATION frames, request body bytes, HTTP/1 head bytes, rate limits `{max, window_ms}` for rapid reset, SETTINGS, PING, PRIORITY, WINDOW_UPDATE, empty frames, provoked resets; pending control frames; telemetry items; `max_anomaly_events_per_kind` (default 32); `max_queued_response_bytes` (default 65536); over all streams of a connection, `max_held_header_list_size` (default 4 MiB) and `max_held_body_bytes` (default 8 MiB); `max_output_buffer_bytes` (default 128 KiB), the response bytes gathered for one write | abuse bounds (CVE-2023-44487, CVE-2019-9512/9513/9514/9515/9518, CONTINUATION floods) |
| `timeouts` | `preface_ms`, `idle_ms`, `send_stall_ms`, `write_ms`, `lifetime_ms`, `settings_ack_ms` (optional; `settings_timeout` violation) | bounded time |
| `cleartext` | `prior_knowledge`, `h2c_upgrade: {response: raw 101 bytes}` or absent | h2c behaviour |
| `http1_on_h2_endpoint` | `close`, `respond{raw}`, `goaway{code,debug}` | answer to an HTTP/1 request that is not upgraded |
| `connect` (optional) | `check_protocol` (default `false`) | `:protocol` allowed only on CONNECT once `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` is advertised (`protocol_not_enabled`) |
| `push` (optional, default absent: never push) | `placement` (`before_headers`, `after_headers`), `pseudo_order` (permutation of `:method :scheme :authority :path`), `copy_headers`, `max_per_response`, `max_per_connection`, `urgency` (default 3), `incremental` (default `false`), `rules[] {path (exact or `prefix*`), method (default GET), statuses (default [200]), promises[] {path, method (GET or HEAD), headers[] {name, value}}}` | server push: which responses carry PUSH_PROMISE, the promised request block, the frame position |

Options a capture showed to be needed:

| Field | Values | Drives |
|---|---|---|
| `decoder` | `allow_long_huffman_padding`, `allow_late_size_update` | where the HPACK decoder is more lenient than RFC 7541 |
| `request_checks` | `method_uppercase`, `method_token`, `path_origin_form`, `options_asterisk`, `require_authority`, `authority_token` (also an empty host), `authority_no_userinfo`, `value_no_controls` (bytes below 0x20 but tab, and 0x7f), `host_matches_authority`, `scheme_http_or_https` (any case), `connect_path_parsed` (the `:path` of a CONNECT with `:scheme` is read as a URI path: a bad `%` escape, `%00` or `..` above the root is `invalid_path`, the query is not read) | request values some servers refuse (violations `invalid_method`, `invalid_path`, `missing_authority`, `invalid_authority`, `invalid_header_value`, `host_mismatch`, `invalid_scheme`); a CONNECT is not checked for its scheme, and for its path only with `connect_path_parsed` |
| `single_value_fields` | lowercase names | request fields a server takes once only (violation `duplicate_single_field`) |
| `preface.join_pending_input` | bool | client bytes already received are read before the preface is written, so the preface and the answers leave in one write |
| `preface.reject_mismatch` | bool | over TLS, bytes that are not the client preface are a bad preface at once, not an HTTP/1 request |
| `preface.split_early_response` | bool | the response to a request that arrived with the client preface has HEADERS and DATA in separate writes |
| `hpack.size_update: on_peer_setting`, `hpack.unindexed_when_too_large` | | when the table size update is sent; how a field larger than the table is written |
| `hpack.max_entry_percent` | 1 to 100 | a response field whose table entry (name + value + 32) is larger than this share of the current dynamic table is written without indexing |
| `hpack.rules[].never_indexed_below` | bytes | a value of the field shorter than this is written never indexed |
| `response_headers.last_fields` | names | fields written after all others, whatever order the handler gave (not on the engine's own refusals) |
| `data.respond_inline` | bool | a response ready at once is written before the next client frame is read |
| `data.read_while_writing` | bool | between the parts of a response larger than `limits.max_output_buffer_bytes` the client's frames are read: a PING is answered and RST_STREAM stops the download. Off: all that the windows allow is written first |
| `data.read_buffers` | `buffer`, `count` | DATA frames bounded by the buffers a server reads a file into |
| `data.cut_as_written` | bool | frames cut when written, so a small window leaves no short remainder |
| `data.reset_unfinished_request`, `data.reset_joins_response` | error code; bool | RST_STREAM after a response that ends before the request, and whether it shares the response's write |
| `goaway.last_stream: highest_opened`, `highest_within_limit`, `highest_answered` | | the stream a GOAWAY names (`highest_answered`: handed to the handler or answered by the engine) |
| `goaway.shutdown_last_stream` | as `last_stream` | the stream a GOAWAY with NO_ERROR names, where it differs |
| `goaway.on_client_goaway: ignore`, `reply_when_idle{code,debug}` | | answer to the client's GOAWAY; `reply_when_idle` finishes the responses under way, drops requests not yet answered, then replies and closes |
| `goaway.after_streams` | count | GOAWAY(NO_ERROR) once this many requests were accepted on the connection |
| `goaway.on_peer_close`, `goaway.shutdown_on_peer_close` | code; bool | GOAWAY when the client half-closes; whether the transport is then shut down (`close_notify`) |
| `errors.overrides[]` | `violation`, `frame?`, `setting?`, `reaction` | a reaction for one frame type or setting (texts differ between frames) |
| `errors.abrupt_close[]` | violations | the close that follows drops the transport without shutting it down |
| `errors.abrupt_close_when_held` | bool | the same for any violation that ends the connection while a response waits for window, or after the client reset one that was not all written |
| `errors.discard_queued_frames` | bool | a connection error drops what is queued and not yet written: only the server preface and the GOAWAY go out. The same for a client GOAWAY under `reply_when_idle` while no request is answered yet |
| `errors.goaway_apart_from_response` | bool | the GOAWAY has a transport write of its own when a response ended in the unwritten output |
| `errors.ignore_data_after_body` | bool | DATA behind the END_STREAM of a request body, while the response is under way, draws no reply (`data_after_end_stream` is still recorded) |
| reaction `goaway.followed_by` | error code | a second GOAWAY, last stream 0, in its own write |
| reaction `refuse_streams` | | every further stream is refused, until `limits.max_refused_streams` ends the connection |
| reaction `respond{status, headers, body}` | | the engine answers the request; `{date}` in a header value is the current date |
| `respond.goaway_on_later_literal_names` | error code | GOAWAY after the response (before the body, if the body cannot be sent) when the first field at fault has an empty value written out, not taken whole from the table, and a later field has a literal name that is not added to the table |
| `respond` templates | | `{date}` and `{body_length}` in header values; `{authority_host}` and `{authority_port}` in the body (the request's `:authority` as a server names its virtual host) |
| `flow_control.stream: {mode: maximum_on_read}` | | one WINDOW_UPDATE that opens the stream window to 2^31-1 when the request body is read (a buffered request: once less than half of the initial window is left); the engine stops reading while `limits.max_request_body_bytes` of streamed body wait |
| `request_checks.name_bytes` | hex bytes and ranges (`21-39`) | bytes a field name may hold besides uppercase letters; absent: the token characters |
| `limits.max_new_streams_per_batch` | count | new streams taken from the input already received; further ones are `new_streams_exceeded` (the count restarts when the input ran dry) |
| `limits.rapid_reset: null` | | no rate of cancellations is counted |
| `timeouts.idle_resets_on_input` | bool, default `true` | whether bytes from the client restart the idle time |
| `timeouts.send_stall_resets_on_input` | bool | whether bytes from the client (PINGs) restart the send-stall time |
| `timeouts.header_block_from_frame_header` | bool | the header-block time runs from the frame header of HEADERS, not from a complete frame; what arrives of the block after the time is up is decoded and dropped |
| `limits` | `max_header_field_bytes`, `max_header_field_bytes_hard`, `max_header_line_bytes`, `max_header_bytes`, `max_header_fields`, `max_header_fields_hard`, `max_path_bytes`, `max_refused_streams`, `priority_flood_per_stream`, `rapid_reset_counts_closed_streams` | request size limits and abuse bounds as servers count them |
| `timeouts.idle_after_request_ms`, `timeouts.header_block_ms` | ms | idle time once a request was made; time to finish a header block |

Violations that a persona only raises when it lists a reaction for them:
`request_trailers` (a second header block on a stream still open), `settings_ack_first`,
`empty_headers_fragment` (HEADERS without a fragment, continued),
`headers_after_end_stream` (HEADERS on a half-closed stream; else `stream_closed`),
`duplicate_single_field`, `malformed_scheme` (a `:scheme` that is not a scheme; else the
`scheme_http_or_https` check), and the forms of CONNECT without `:protocol`:
`connect_authority_form` (host and port only), `connect_with_target` (`:scheme` and
`:path`) and `connect_with_partial_target` (one of the two); a form not listed is
`connect_request`. `empty_pseudo_header` and `new_streams_exceeded` default to RST_STREAM
(PROTOCOL_ERROR and REFUSED_STREAM), `held_headers_exceeded` to RST_STREAM
(REFUSED_STREAM).

**What one connection holds.**

* **Requests not yet answered.** The header lists of requests whose body has not ended or
  whose handler has not returned stay within `limits.max_held_header_list_size` over all
  streams (name + value + 32 a field, trailers included). In memory a field takes at most
  about 80 bytes besides name and value, twice that for spare room, and each name and value
  is an allocation of its own: with fields of one byte, the default 4 MiB of list came to
  some 30 MiB resident. A block above the limit is `held_headers_exceeded`; one that opens a
  stream also counts toward `max_refused_streams`, trailers do not. A connection that holds
  nothing takes a block of any size `max_header_list_size` allows.
* **Request bodies.** Bytes kept for requests that are not streamed stay within
  `max_held_body_bytes`; past it a body is cut short (`meta.body_truncated`), with nothing
  on the wire. Streamed bytes that wait for a handler are bounded by the stream windows
  (with `maximum_on_read`, reading stops at `max_request_body_bytes` over all streams), in at
  most 33 parts a stream.
* **Output.** Response frames are gathered up to `max_output_buffer_bytes`, plus one frame
  or header block, and written before more are gathered. What does not fit waits with its
  stream, which stays open and counts toward `max_concurrent_streams`. So the responses the
  engine holds are those of at most that many streams, as the handler returned them (a body
  the handler shares between responses is held once).
* **Besides:** a header block of up to `max_header_block_bytes` while it arrives, a frame of
  up to the advertised `SETTINGS_MAX_FRAME_SIZE` (16 MiB with the nginx personas),
  `max_queued_response_bytes` of a streamed response on each stream, and whatever the
  handler keeps of what it was given.

A credential repeated in one request by table references is reported once, and a request
reports at most `max_telemetry_items` of them.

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
the connection after a non-terminal reaction. After a GOAWAY that ends the connection (the
reply to the client's while no stream is open, or that of
`respond.goaway_on_later_literal_names`) no PING or SETTINGS still being read is
acknowledged. Apache 2.4.72 does the same for a PING sent behind its client's GOAWAY once
the settings are exchanged; where it does otherwise is under "Known gaps".

Captured personas are in `profiles/h2/` (next section). Example personas for tests:
`tests/fixtures/illustrative-alpha.yaml`, `illustrative-beta.yaml`; **both are UNVERIFIED —
written for tests, not captured from any product.**

## Captured personas and the observation tool

`examples/h2observe` is a frame-level client over TLS with ALPN `h2`, built on this crate's
codec. A probe is a script of writes and waits; what the server does is recorded per TLS
record: frames, SETTINGS in order, each header field with its HPACK representation, index
and Huffman use, DATA sizes, how and when the connection ends. There are 297 probes:
connection start, request and response forms (GET, HEAD, 404, 304, ranges, POST), header
encoding and the dynamic table, flow control, PING, PRIORITY, one probe per protocol error,
field-name bytes, limits (streams, header list, stream ids, rapid reset in one burst, in
batches and one at a time, floods), push, uploads that an application behind a proxy reads,
connection errors behind queued output and behind held responses, the forms of CONNECT,
fields sent twice, empty values, schemes and control bytes, slow input, idle (also with
PINGs) and graceful close, how response fields are written (by name, value and size), a
GOAWAY in the write of its request, a fault before an empty field value, the `:path` of a
CONNECT, 200 requests for a 40 000 byte file in one write, a PING and a RST_STREAM while a
7 MB download is not being read, and DATA behind the END_STREAM of a body. A probe runs
three times, those added later five (the slow ones
three), the floods ten; runs that differ are kept as variants.

```
cd crates/rsh-http2
H=../../profiles/h2/nginx/1.30.9
cargo run --example h2observe -- site <docroot>          # adds the four large files
cargo run --example h2observe -- observe --addr <ip:port> --authority <name> --out obs.json
cargo run --example h2observe -- stability obs.json      # probes whose runs disagree
cargo run --example h2observe -- compare $H/observation.json obs.json   # observed again
cargo run --example h2observe -- compile $H --label nginx/1.30.9   # persona + provenance
cargo run --example h2observe -- check $H [--only ids] [--show]    # check.json
```

The site is `lab/refs/_shared/personas/northwind/site` plus the files `site` writes, all with
one mtime. The two `post-proxied` probes need a location `/app/` that passes the request to
an application (see `source.yaml`); against a server without one they record its answer to
that path. The `fields-*` probes likewise need four locations under `/fields/` that add
response fields. A profile directory holds `source.yaml` (reference, image digest, dates),
`observation.json`, `persona.yaml`, `provenance.json` (for every value, the probes it was
read from, or `assumed: ...`) and `check.json` (the persona served by this engine and
observed by the same tool: what differs).

| Profile | Reference | Probes that differ |
|---|---|---|
| `profiles/h2/nginx/1.30.9` | `nginx:1.30.9-alpine`, TLS port | 4 of 297 |
| `profiles/h2/nginx/1.28.3` | `nginx:1.28.3-alpine`, TLS port | 4 of 297 |
| `profiles/h2/apache-httpd/2.4.72` | `httpd:2.4.72-alpine`, TLS port, `mod_http2` enabled | 7 of 297 |

The Apache reference of the lab does not offer `h2` and its TLS persona offers `http/1.1`
only: the Apache persona is for a deployment that enables HTTP/2, not for a replica of that
reference.

**In a farm**, `catalog.h2_personas` / `catalog.h2_by_profile` load these files and `h2` is
served, but the compiled nginx bundles hold routes for HTTP/1.0 and HTTP/1.1 only, so every
HTTP/2 request is answered 404 (`profiles/h2/README.md`).

A comparison ignores what a server cannot repeat (dates and times, header block bytes, how
the frames of concurrent streams interleave within a record, multipart boundaries), compares
DATA payloads by digest, allows 2 s on close and frame times, zeroes the frame counts of the
two rapid-reset floods, of the burst of large files and of the two downloads that are not
read (how many depends on what the sockets on the way hold), and the DATA count of the probes
that open and reset streams in one write (`normalise` in
`examples/h2observe/tool/observe.rs`). A probe that stops reading runs with a small receive
buffer, and in the tests over a 64 KiB pipe.

### What the reset probes showed

nginx bounds the new streams it takes from one read of its input (256 of 300 sent at once,
2 x its advertised 128), refuses the rest with REFUSED_STREAM, and after more than 128
refusals sends GOAWAY(NO_ERROR) with `close_notify`. Cancellations one at a time are not
counted: all of 1000 are answered, then `keepalive_requests` ends the connection. The
outcome "about 230 streams served, then a close without GOAWAY" that the floods also show is
the reference failing to write its queued GOAWAY to a client that reads late, not a limit;
the engine writes it.

## Verified against real systems

* The three captured personas against their captures: `tests/captured.rs` runs every
  probe's script against the engine (TLS over an in-memory pipe, paused clock) with a
  handler that answers with the reference's status, fields and body, and fails on any probe
  that differs and is not listed in the profile's `check.json`. It also checks that
  `persona.yaml` and `provenance.json` are what the compiler makes of `observation.json`,
  that every persona value has a provenance entry, and that a changed persona is noticed.
  Where the refusal is the engine's (CONNECT, a field sent twice, schemes, userinfo, control
  bytes, empty values), it is also replayed with a handler that serves everything.
  This compares the engine with a recording; it does not contact the reference.
* The captures repeat: the three references observed a second time with the same tool
  (one run per probe, `h2observe compare`) behaved as one of the first capture's runs in
  209 (nginx 1.30.9, the other `flood-rapid-reset`), 210 (nginx 1.28.3) and 208 (Apache,
  the others `data-concurrent` and `header-name-8193`) of the 210 probes of the first
  capture. Of the 28 probes added later, 21 (all but the floods, two of the bursts and the
  timeouts) were observed a second time: all behaved as before on both nginx,
  and 20 on Apache (the increment returned for a proxied upload was 40000 instead of 32768,
  which one of ten runs also showed). The 21 probes of 2026-12-24T15:59Z were observed a
  second time (one run each): all behaved as before on the three references.
* `tests/observed_limits.rs` and `tests/observed_faults.rs` pin the behaviours the captures
  added to the engine with a fixture persona.
* About 200 further variations of the probes of connection errors, CONNECT, fields sent
  twice, schemes, value bytes, empty values and held responses were sent once to the engine
  (with each captured persona) and to the three references, comparing statuses, frame types
  and error codes (no test repeats this). Apart from what the handler decides and the gaps
  listed below, they agreed.
* Behind the output bound and `read_while_writing`, measured on the three references with a
  script of its own besides the probes (2026-12-24, two series of five runs): of 200 requests
  in one write nginx answered 178 to 200 for the 1380 byte start page, 132 to 172 for 20 000
  bytes, 130 to 138 for 40 000 and 128 to 135 from 100 000 bytes on, and refused the rest;
  Apache answered 100 to 134. With a 16 MB download read slowly, nginx answered a PING after
  1.2 to 1.8 MB more and stopped after a RST_STREAM within 1.3 MB; Apache did both only
  after the whole file.
* The captured personas serve the `h2` crate and `curl --http2` over TLS (GET, a 200 000
  byte file, HEAD).
* A farm (`rsh-farm`, the nginx 1.30.9 bundle) with the configuration of
  `profiles/h2/README.md` passes `--check`; `curl --http1.1` of `/` is answered 200 and
  `curl --http2` 404.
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
  `limits.max_telemetry_items`; `H2Summary::client_goaways` counts them all), header lists
  and bodies held over all streams, 250 requests for 1 MB from a client that opens wide
  windows and reads nothing, 20 000 one-byte DATA frames for a handler that reads late, a
  credential repeated 10 000 times, 300 000 ignored
  frames beside 127 responses that wait, 160 000
  repeated fields (the checks cost in proportion to the number of fields), frames and
  lingering input that are always ready against
  `lifetime_ms`, a header block of 16 000 table references, a window
  that stays closed (`tests/hostile.rs`, `tests/behaviour.rs`, proptest).

## Not verified (assumptions)

* The captures were taken from private copies of the lab references (same image,
  configuration, content and certificate) reached directly, not through the lab gateway, on
  one x86_64 host. Times are those of that host; nothing was observed over a network with
  latency or loss. The proxied uploads were observed on a second copy with a `/app/`
  location added.
* Values the probes do not determine are marked `assumed` in `provenance.json`: the flood
  limits for SETTINGS and PING (100 000 per second: 60 000 were answered in some runs and
  other runs closed at counts that varied from run to run, so no limit was found), for
  WINDOW_UPDATE and empty DATA, the reaction to violations no probe raises,
  `timeouts.lifetime_ms` and `write_ms`, `goaway.linger_ms`, Apache's rapid-reset window of
  30 s (the reference ended a burst of 1001 cancellations; over what time it counts was not
  probed), the order and interleaving of concurrent responses, and the engine's own memory
  bounds.
* `limits.max_output_buffer_bytes` (128 KiB) is the engine's choice. It decides how many of a
  burst of large responses are refused and how much is written before a PING is heard; on the
  references both follow from the socket buffers of the host, so they vary with it.
* `errors.ignore_data_after_body` was observed where nginx does not read the body (a static
  file, a refused request). The engine applies it to every request that brought DATA; what
  nginx does behind a body it forwards (`proxy_pass`) was not observed.
* nginx's bound on new streams per batch was observed as 256 of 300 streams sent in one
  write (one of five runs of 1.28.3 took 243); what nginx takes as one batch when the input
  arrives in pieces over a slow network was not observed.
* `maximum_on_read` was observed with a buffering `proxy_pass` location; for a buffered
  request the engine sends the update later than nginx would for a location that reads.
* Not observed at all: cleartext h2c, anything with the client's `ENABLE_CONNECT_PROTOCOL`,
  server push (none of the three pushed in these configurations), CGI, and anything proxied
  but the upload probes.
* How a response field is written was observed only for the names the probes' responses
  brought (`hpack.rules`, and `hpack.default_literal` in `provenance.json`). Any other name
  is written by the persona's default (Apache: added to the table; nginx: not added), which
  is assumed. That the value's length matters was probed for `cookie` only (19 and 20
  bytes), beside the share of the table (Apache: 3072 and 3073 bytes of 4096, 750 and 751 of
  1000).
* `connect_path_parsed` comes from nine paths on nginx. That an encoded slash (`%2f`)
  separates segments and that empty segments are merged before `..` is counted is assumed.
* The response a persona is served with comes from the handler. The status and fields of an
  application's answers (which resources exist, their headers, `range` and conditional
  handling) are the HTTP profile's business, not this persona's.
* Which error a server reports first when a frame is wrong in two ways (stream identifier is
  checked before length) is an engine choice, not a persona field.
* Effective local settings apply immediately (the client is allowed the default 65 535-byte
  window until it acknowledges a smaller one).
* The Akamai-style text format is our own rendering.

## Known gaps

* **A farm answers every HTTP/2 request with 404** with the compiled nginx bundles: their
  routes list the HTTP forms HTTP/1.0 and HTTP/1.1 and `rsh-profile` matches the version
  (`HTTP/2`). Closing it needs `rsh-profile` or `rsh-farm` to let an HTTP/2 request match
  the HTTP/1.1 form of a route, or HTTP/2 forms in the bundles from an HTTP/2 capture of
  the HTTP corpus.
* **How many requests of one burst are served depends on the handler.** A request counts
  toward the concurrent-stream limit until its response is written (or, past
  `max_output_buffer_bytes`, has found room in the output). With
  `data.respond_inline` a response that is ready at the first poll is written before the
  next frame is read, as a server does for a file; a handler that waits for anything
  (`rsh-farm`'s records each exchange) leaves its streams open while the rest of the same
  read is processed, so requests of one write above the advertised limit are refused, as
  by a server that proxies (`tests/observed_faults.rs`,
  `a_burst_is_served_in_full_only_by_a_handler_that_answers_at_once`).
* Which bytes and forms each server refuses in `:authority` differ between the three and
  from the token rule `authority_token` applies; only userinfo and an empty host are
  modelled. Apache answers a CONNECT whose port is not a number with a page naming port 0,
  and refuses some punctuation in a CONNECT host with 400; the engine answers the first
  like any other CONNECT without a port and takes the second as a host. nginx 1.30.9 answers
  only 400 for `:authority` `a..b` with an empty `:path` and a later literal field name; the
  engine adds GOAWAY(PROTOCOL_ERROR) and closes. A CONNECT with
  `:scheme` and `:path` whose `:authority` nginx refuses gets 400 from nginx and 405 from
  the engine: `a:99999`, `a?b`, `a/b` and `a..b` on 1.30.9, `a/b` and `a..b` on 1.28.3
  (seen 2026-12-24).
* Apache drops what is queued when the faulty frame comes in the same read of 8 KiB as what
  queued it; the engine reads 16 KiB at once, so a write between the two sizes gets a PING
  answer from Apache and none from the engine.
* Apache refuses streams over its limit of 100 with REFUSED_STREAM while the client has not
  acknowledged the server's SETTINGS, and closes with GOAWAY(PROTOCOL_ERROR) once it has
  (seen 2026-12-24); the persona has the second only, so the engine closes in both.
* **Apache can end the connection when a request it has just refused gets another frame in
  the same write**; the engine only resets the stream. Each of these did so in ten runs of
  ten: RST_STREAM after a request with an uppercase field name or without `:path`
  (GOAWAY(INTERNAL_ERROR), `The user callback function failed`), WINDOW_UPDATE of 0 after
  the former (GOAWAY(PROTOCOL_ERROR)), DATA after the latter (GOAWAY(STREAM_CLOSED); after
  the former Apache only reset the stream, as the engine does). A well-formed request
  cancelled right after it is sent gets the INTERNAL_ERROR GOAWAY in some runs (it depends
  on timing); the engine does not.
* **Client errors the engine does not answer as Apache does** (no captured probe sends
  them; seen 2026-12-24, ten runs each, nginx answering as the engine does):
  * a SETTINGS ACK the server did not ask for: Apache sends GOAWAY(PROTOCOL_ERROR,
    `SETTINGS: unexpected ACK`), the engine nothing;
  * 33 entries in one SETTINGS: GOAWAY(ENHANCE_YOUR_CALM,
    `SETTINGS: too many setting entries`), the engine takes them;
  * a client GOAWAY naming an odd last stream (5): GOAWAY(PROTOCOL_ERROR,
    `GOAWAY: invalid last_stream_id`), the engine NO_ERROR;
  * a client GOAWAY with ENHANCE_YOUR_CALM while a response waits for window: Apache closes
    at once with GOAWAY(NO_ERROR) and no response, the engine writes the response headers
    and waits;
  * a padded DATA frame without its pad length byte: PROTOCOL_ERROR
    (`DATA: insufficient padding space`), the engine FRAME_SIZE_ERROR;
  * 81 920 body bytes in one write: GOAWAY(FLOW_CONTROL_ERROR) in nine runs of ten, where
    the engine answers and resets the stream with NO_ERROR, as the tenth did.
* **Apache, frames in the same write as the client's GOAWAY** (seen 2026-12-24, three runs
  each, the settings exchanged before; both nginx versions did as the engine in each):
  * a request Apache refuses (method `G T`), the GOAWAY, a PING and a SETTINGS: Apache
    acknowledges both before its RST_STREAM and GOAWAY, the engine neither;
  * the GOAWAY, then a GET: Apache closes without a GOAWAY, the engine sends
    GOAWAY(NO_ERROR);
  * the GOAWAY, then a request Apache refuses: Apache also sends RST_STREAM;
  * the GOAWAY, then RST_STREAM on an idle stream: GOAWAY(PROTOCOL_ERROR,
    `RST_STREAM: stream in idle`), the engine NO_ERROR;
  * the GOAWAY, then a PING of 3 bytes: GOAWAY(FRAME_SIZE_ERROR), the engine NO_ERROR; with
    a GET before the GOAWAY, Apache names stream 1 and the engine closes without one.

  In the first write of a connection Apache differs again: it also acknowledges a PING
  behind the GOAWAY.
* Apache applies its 8190-byte field limit to the fields of one name joined together (431
  when the joined value, the name and 4 come to more than 8190); the engine measures each
  field alone and serves them. Seen 2026-12-24 with three `x-e1` fields of 2727 bytes and
  with five `cookie` fields of 3000.
* Apache's GOAWAY for a **stream** window that WINDOW_UPDATE pushes past 2^31-1 carries the
  debug text `WINDOW_UPDATE: window size overflow`; the engine's carries none (the persona
  has one text for both windows, and Apache's for the connection window is empty).
* Trailers on a GET whose response waits for window draw RST_STREAM(INTERNAL_ERROR) from
  Apache (seen 2026-12-24); the engine takes them.
* `max_held_header_list_size` and `max_held_body_bytes` are the engine's own bounds, not
  observed on the references: a client that keeps more than 4 MiB of header lists open
  across its streams gets RST_STREAM(REFUSED_STREAM) on the next request.
* **nginx, two things the engine writes differently** (seen 2026-12-24 on both versions).
  The `vary` that `gzip_vary on` adds has the static table name (index 59) and is added to
  the dynamic table; the persona writes the name out and does not add it, as nginx does for
  `add_header`, and the engine cannot tell the two apart. A header string that declares more
  bytes than nginx takes (70 000) ends the connection with GOAWAY(ENHANCE_YOUR_CALM), the
  engine's with FRAME_SIZE_ERROR.
* With no window for the body, Apache's response HEADERS come in some runs and not in
  others; the engine always writes them.
* nginx returns stream window only where it reads the request body (a proxied location; a
  static one answers 405 and returns nothing). `rsh-farm` streams every upload to record it,
  so with these personas each request with a body gets the WINDOW_UPDATE of a location that
  reads.
* Differences left in the captured personas (`check.json`):
  * nginx 1.30.9 and 1.28.3, `range-multi`: nginx writes the last DATA frame of a
    multipart response (the last part's content and the closing boundary) in a TLS record of
    its own; the engine puts it with the frame before.
  * nginx 1.30.9 and 1.28.3, `goaway-mid-download`: a record boundary inside a download
    held back by both windows that the client opens with two updates in one write.
  * nginx 1.30.9 and 1.28.3, `goaway-with-ping-request`: with a PING, a request and a GOAWAY
    in one write nginx writes the DATA of the response in a TLS record of its own; the
    engine puts it with the frames before.
  * Apache 2.4.72, `empty-method-then-ping`: Apache writes the PING and SETTINGS
    acknowledgements before the RST_STREAM of the request it refused just before them; the
    engine writes the RST_STREAM first.
  * nginx 1.30.9 and 1.28.3, `cancel-paced`: the reference ends the connection without
    `close_notify`, the engine with one.
  * Apache 2.4.72, `cancel-paced`, `cancel-paced-open`: after about 690 cancellations one
    at a time (at once when the cancelled responses were held back by a zero window)
    `mod_http2` answered no further request within 5 s; the engine answers each.
  * Apache 2.4.72, `post-proxied`, `post-proxied-trailers`: a proxied response keeps the
    application's header order; the persona writes `date` and `server` last on every
    response the handler gives.
  * Apache 2.4.72, `close-write-early`: for a client that half-closes right after its
    request, the reference's most common run wrote HEADERS, GOAWAY, DATA in one write. The
    engine writes its GOAWAY before or after the whole response, depending on when the
    handler answers. The reference's runs disagree here too (some send only the GOAWAY).
  * Apache 2.4.72, `single-value-expect`: the 417 to a second `expect` has its fields in
    another order; the answer is the handler's, and the persona writes `date` and `server`
    last on it.
* Probes whose runs differed are compared with every run seen
  (`h2observe stability`); a run the capture never saw would differ.
* **A request sent during a large download waits for its end** (nginx personas,
  `scheduling: sequential`): nginx answers it as soon as the socket drains, and alternates two
  large downloads where the engine sends one after the other (seen in review with files larger
  than the socket buffers and wide windows; not in the probes).
* **DATA behind a request body** (nginx personas). nginx discards a body it does not read, so
  it ends the response with RST_STREAM(NO_ERROR) even when the body has ended; the engine
  does so only if the response was written before the END_STREAM was read, so a handler that
  is not ready at once (`rsh-farm`'s) or takes whole requests misses it on every request with
  a body. Behind `proxy_pass` nginx answers late DATA with RST_STREAM(STREAM_CLOSED), and late
  DATA past the stream window draws RST_STREAM(FLOW_CONTROL_ERROR); the engine sends nothing
  for either.
* **Errors and half-close during a download** (nginx personas): on a connection error nginx
  closes with no GOAWAY that the client sees, the engine sends one; a stream window pushed
  past 2^31-1 gets RST_STREAM(FLOW_CONTROL_ERROR) from nginx and GOAWAY from the engine; on a
  client's `close_notify` and FIN nginx stops the download, the engine finishes it.
* **`priority: rfc7540` with `priority_share: proportional`** costs, per connection
  WINDOW_UPDATE, work that grows with the square of the waiting streams times the depth of
  the dependency chain, limited only by `window_update_flood`. No captured persona uses the
  mode; do not expose a persona that does before this is bounded.
* A response body that the handler does not share between requests is held once per open
  stream, up to `max_concurrent_streams` copies.
* Push and scheduling are not checked against a real server: the three references did not
  push, and the interleaving of small concurrent responses varies. No `Link: rel=preload`
  reading; a streaming handler that answers with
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
cargo test            # unit, behaviour, observed_limits, observed_faults, interop, preface, captured, proptest
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The curl tests in `tests/interop.rs` skip (with a message) when `/usr/bin/curl` lacks HTTP/2
support, and the curl part of `real_clients_are_served` when `curl` does. No test needs
Docker or the network.
