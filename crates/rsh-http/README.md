# rsh-http

A byte-exact, tolerant HTTP/1.x server engine (architecture §2.4, fidelity layer L4).

General-purpose HTTP libraries normalise header order and casing and reject malformed input
uniformly. Real servers differ exactly there, and scanners use those differences. This crate
is **mechanism only**: it gives a handler a lossless view of every byte received and sends
exactly the bytes the handler's plan describes. It decides nothing about content: every
response, including the response to malformed or non-HTTP input, comes from the handler or
from the connection policy.

## Public API

```rust
// Serve one connection (the crate never binds or listens).
pub async fn serve_connection(io: impl rsh_base::Io, conn: ConnInfo, policy: Arc<ConnPolicy>,
    handler: Arc<dyn HttpHandler>, env: Arc<dyn Env>) -> Result<HttpSummary, HttpError>;
// Same, and hands the stream back when a plan asks for an abortive close (RST).
pub async fn serve_connection_with_abort<I: Io>(io: I, ...) -> Result<Served<I>, HttpError>;
// The same parser without I/O: tests, corpus tooling, offline analysis of captures.
pub fn parse_request(input: &[u8], policy: &ConnPolicy) -> Parsed;

#[async_trait]
pub trait HttpHandler: Send + Sync + 'static {
    async fn respond(&self, conn: &ConnInfo, input: &ExchangeInput) -> ResponsePlan;
    // Optional: before a declared body is read (Expect: 100-continue, early 413...).
    async fn before_body(&self, conn, head: &RequestHead, anomalies: &[Anomaly], info: &BodyInfo)
        -> BodyAction;   // Read { interim } | Respond { plan, drain_body } | RespondThenDrain { plan }
    // Optional: the raw stream after an After::TakeOver plan (101 upgrade, CONNECT).
    async fn take_over(&self, conn, input: &ExchangeInput, stream: TakenStream);
    // Optional: typed events as they happen.
    fn on_event(&self, conn: &ConnInfo, event: &HttpEvent);
}

pub fn authorizations(head: &RequestHead) -> Vec<Authorization>;   // scheme + raw token
pub fn basic_credential(a: &Authorization) -> Option<CapturedCredential>;
pub fn digest_authorization(a: &Authorization) -> Option<DigestAuthorization>; // ordered params
pub fn digest_credential(a: &Authorization, method: &[u8]) -> Option<CapturedCredential>;

// Twin relay: where a response ends and its parts, lossless and bounded.
pub fn parse_response(input: &[u8], ctx: &ResponseContext, limits: &ResponseLimits)
    -> ResponseParse;  // Complete { response, consumed } | Incomplete | Invalid { reason }
pub fn response_end(input: &[u8], ctx: &ResponseContext, limits: &ResponseLimits) -> Option<usize>;
// Header edits on a planned payload (used for `last_request.edits`).
pub fn edit_response_head(payload: &Payload, edits: &[HeaderEdit]) -> Payload;
```

`ResponseContext { head_request, connect_request, at_eof }` says what the response answers;
`ParsedResponse` holds the interim (1xx) heads, the final head (status line, version, status,
reason, fields in order), the framing (`none`, `content_length`, `chunked`,
`close_delimited`, `tunnel`), the body (wire bytes, decoded bytes, trailers), the exact raw
bytes and framing anomalies. A close-delimited body is complete only with `at_eof`.

`DigestAuthorization` keeps every parameter in order (`name`, unquoted `value`, exact `raw`,
`quoted`), plus what did not parse (`malformed`, `rest`). The engine emits Digest credentials
as `CapturedSecret::ChallengeResponse { scheme: "http-digest-<algorithm>", challenge:
"realm:nonce:method:uri:qop:nc:cnonce", response }` (`domain` is the realm).

`ExchangeInput { index, last_allowed, exchange, peer_closed }` where `exchange` is either

* `Request { head, body, anomalies, timing, expect_continue }` — `head.raw` holds every byte
  of the head; `leading`, `request_line`, each `HeaderField::raw` and `terminator` are exact
  slices that concatenate back to it; `method`, `target`, `version` are byte views
  (`version_token` splits the raw version: name, slash, major, dot, minor, numeric values,
  `canonical`, trailing whitespace, so `HTTP/1.01` and `http/1.1` stay visible); headers
  are in received order with original casing; `body.raw` is the wire body (chunk framing
  included), `body.data` the decoded payload; or
* `Unparseable { raw, cause, anomalies, partial }` — every byte received for the exchange,
  why it could not be delimited (non-HTTP, cutoff, limit, timeout, EOF) and a best-effort
  partial head.

### Anomalies

The parser never rejects. It reports an ordered `Vec<Anomaly>` (serde, `kind`-tagged, with
byte offsets): leading empty lines, bare LF/CR, empty or invalid method bytes (NUL and
controls included), missing target, request-line whitespace, whitespace or invalid bytes in
the target, absolute/authority/asterisk/unrecognised target forms, CONNECT without authority,
missing/bad/unusual version, HTTP/0.9 simple request, HTTP/2 preface, obs-fold, continuation
without header, missing colon, empty name, whitespace before colon, invalid name/value bytes,
missing or duplicate Host, invalid/duplicate/conflicting Content-Length, CL with TE, TE not
ending in chunked, repeated chunked, unknown or non-canonical codings, TE in HTTP/1.0, unknown
expectation, every size limit, every chunk-framing error, incomplete at timeout or EOF,
non-HTTP signatures (TLS, SSLv2, SSH, TPKT, SMB, binary), pipelined data, trailing garbage,
a request line or header line rejected by the persona's grammar (offset, byte, part), a
version accepted only by the lenient version syntax, a client half close, and truncation of the list itself.

### ResponsePlan

```text
ResponsePlan { delay_ms, interim: [Interim { delay_ms, payload }], response: Payload, after }
Payload  = None | Raw { segments: [Segment { delay_ms, bytes }] } | Message(Message)
Message  = { status_line, headers: [Field{name,value} | Raw{raw}], line_ending, body,
             body_delay_ms, write_mode: coalesce | per_part }
BodySpec = Empty | Bytes { data, delay_ms } | Segments { .. }
         | Chunked { chunks: [{ delay_ms, size?, ext, data }], last: { size?, ext, trailers, omit },
                     hex_case, size_width }
After    = KeepAlive | Close (FIN) | Reset (RST) | HalfClose { linger_ms } | Hang { duration_ms }
         | TakeOver
```

The engine adds nothing: no `Date`, `Content-Length` or `Connection`. Each segment is one
write followed by a flush, after its delay. Byte strings (`RawBytes`) serialise as plain
strings when UTF-8 and as `{"base64": ...}` otherwise; `{"hex": ...}` is accepted too.

## Connection policy reference (`ConnPolicy`, serde, every field optional)

| Field | Meaning |
|---|---|
| `limits.max_request_line`, `max_header_line` | Longest line (terminator included unless `count_terminator: false`) |
| `limits.line_cutoff` | When a line still arriving is cut: `exceeded` (one byte past the limit) \| `certain` (when the line can no longer fit) \| `line_end` (only once its LF arrives) |
| `on_limit.request_line`, `header_line`, `headers`, `head` | Answer to each head limit: `{type: delegate}` (handler) \| `{type: close}` \| `{type: plan, plan}` |
| `limits.max_headers`, `max_head` | Physical header lines; whole head |
| `limits.max_leading_empty_lines`, `on_limit.leading_empty_lines` | Empty lines skipped before a request line (CRLF or bare LF); one more is answered as `on_limit` says. Absent: no limit |
| `limits.max_body`, `max_body_wire` | Decoded body; body on the wire (chunk overhead) |
| `limits.max_chunk_line`, `max_trailers` | Chunk-size line; trailer section |
| `limits.max_anomalies`, `read_chunk` | Anomaly list cap; bytes asked per read |
| `limits.close_grace_ms`, `close_grace_bytes` | How long, and how much, is still read from a client that can no longer be answered (default 2,000 ms and 256 KiB; 0 reads nothing more) |
| `limits.stored_request_bytes`, `stored_requests` | For callers that keep each request as an object (the farm): most bytes of one (default 64 KiB, at most 16 MiB; 0 keeps none) and most requests of a connection (default 1,024, at most 65,536). The engine only carries them |
| `limits.publish_queue`, `publish_queue_bytes` | For callers that record a request behind its answer (the farm): most records of a connection waiting (default 16, 1 to 1,024) and the bytes they hold (default 1 MiB, at most 64 MiB); past either, the next request waits. The engine only carries them |
| `timeouts.initial_idle`, `keepalive_idle`, `header`, `body` | `{ after_ms, on_fire: close \| delegate \| plan{plan} }` |
| `timeouts.send_ms`, `max_connection_ms` | Per-write bound; hard lifetime cap (take-over included) |
| `timeouts.header_start` | Header timer starts at `first_byte` \| `accept` (first request) \| `wait_start` (every request) |
| `timeouts.header_min_rate`, `body_min_rate` | `{ bytes_per_sec, max_ms? }`: each byte received extends the phase timeout (to `max_ms` at most); the deadline is also checked between reads |
| … `min_read_wait_ms`, `max_read_wait_ms` | A read waits at least / at most this long (0, absent: the deadline alone). With a minimum, a read may bring bytes after the deadline: a head completed then is too late, a body completed then is taken |
| … `hold_back_unterminated_line` | Header rate only: the bytes of an unfinished line count once more has arrived |
| `timeouts.header_before_request_line` | What the header timer does while the request line is incomplete, instead of `header.on_fire` (absent: the same) |
| `parse.version` | `{ case_insensitive_name, max_digits, leading_zeros, major_decides_above? }`: which version tokens parse; with `major_decides_above`, a major number above it parses as `major.0` whatever follows it on the line, and `request_line_rules` judge nothing after the deciding digit |
| … `minor_leading_zeros`, `minor_max` | Leading zeros of the minor number (absent: as `leading_zeros`); a minor number of any length up to this value instead of up to `max_digits` |
| … `answer_on_deciding_byte` | With `major_decides_above`: the request is delivered as soon as the byte that takes the major number above it arrives; nothing further is read or waited for (the grammar must judge at the byte) |
| `non_http.request_line_rules` | Request-line grammar checked byte by byte; the first rejected byte ends the exchange (`invalid_method_byte` cause): byte sets per part (`method`, `target`, `target_first`, `version`, `after_version`, separators), version prefix, `version_pattern` (counted repetitions `[{ set, min, max?, max_value? }]` after the prefix; `max_value` bounds the number the element's digits make), `max_method`, `max_version`, `max_target`, `max_separators`, bare LF/CR, missing parts, leading empty lines; with `reject_at_line_end` the line is judged when its LF arrives (size limits still apply while it arrives) |
| `non_http.header_line_rules` | The same for header lines (`header_line_rejected` first, cause `invalid_method_byte`): `name_first`, `name`, `value` byte sets, `max_name`, `empty_name`, `space_before_colon`, `missing_colon`, `obs_fold`, `fold_before_first_field`, `bare_lf`, `cr_requires_lf`. Every default accepts |
| `interim.expect_continue`, `only_with_body`, `min_version` | Interim responses sent for `Expect: 100-continue` when the handler's `before_body` gives none |
| `continue_when_body_arrived` | `100 Continue` when body bytes came with the head: `send` (default) \| `skip_if_any` \| `skip_if_complete`; other interim responses are sent either way |
| `last_request.edits`, `last_request.after` | On the exchange `max_requests` ends: header `set` / `remove` / `add` on the planned head; end replacing `keep_alive` |
| `edit_interim_responses` | `last_request.edits` apply to that exchange's interim responses too (default: only the final one) |
| `half_close.detect_ms`, `half_close.on_request` | Look for the client's FIN after each complete request; then `answer` \| `close` \| `plan{plan}` |
| `linger.on_close`, `close_linger_ms` | Lingering for `after: close`: `never` \| `when_unread` \| `always` |
| `linger.read_timeout_ms`, `max_bytes`, `shutdown_first` | Lingering stops after an idle read or that many bytes; FIN before or after |
| `parse.http09_simple_request` | A two-token request line ends the head |
| `parse.framing_precedence` | CL+TE: `transfer_encoding` \| `content_length` \| `invalid` |
| `non_http.on_signature` | `parse_as_http` \| `deliver` \| `deliver_after_record` (whole TLS record) |
| `non_http.cutoff_on_invalid_method_byte` | Answer at the first byte that cannot be in a method |
| `leftover.pipelined`, `leftover.garbage` | `process` \| `discard` \| `close` |
| `leftover.after_framing_error` | `close` \| `continue` (desynchronise like a lenient server) |
| `eof.incomplete_head`, `eof.incomplete_body` | `close` \| `delegate` |
| `max_requests` | Exchanges per connection; the last one is flagged `last_allowed` |

`ConnPolicy::default()` is **engine-neutral, not any product**: generous limits, one-minute
timeouts that close silently. A product profile sets every field from captures (rule R1).
Timeout plans and keep-alive after a timeout are treated as close.

`rsh_http::read_verdict(after_ms, rate, phase, arrivals, complete_after)` says what the
engine does with a head or body whose bytes arrive at given times, with the arithmetic the
engine uses; `rsh-lab` derives the two rates with it when the captures hold timed probes,
which those of the lab corpus do not.

## A client that leaves

A write that fails, a send timeout or a read error mean the client cannot be answered. A reset
does not drop what the kernel had already delivered. The engine reads it, within
`limits.close_grace_*`, and records every request and the piece left. For each of them it
emits `unanswered` and then `request_received` or `unparseable` (and `credential`), and asks
the handler nothing: no `respond`, no `before_body`. A body an early answer did not wait for
is still drained and reported. An end of stream alone is not a loss: a client that closed only
its sending side is answered as before.

## Events

`HttpEvent` (serde, `event`-tagged): `request_received`, `unparseable`, `credential`
(`Basic` and `Digest` as `CapturedCredential`), `interim_sent`, `response_sent` (bytes, first/last byte
times, completeness, plan source), `body_drained`, `linger_discarded`, `connection_ended`
(`HttpSummary` with the `EndReason`), `unanswered` (see above). Times are microseconds since connection start, from
`Env::monotonic`. The raw stream itself is recorded by the caller wrapping `io`.

## Verified and not verified

Verified by tests in this crate: parser behaviour on every anomaly class, lossless
reconstruction of every input, byte-exact plan serialisation, timing of delays and timeouts
under tokio's paused clock, keep-alive, pipelining, each close mode (RST checked on a real TCP
socket), take-over, `100-continue`, early response with body drain (kept alive, or drained before a close and closed at the body timeout), and interoperability with
`/usr/bin/curl` (keep-alive reuse, chunked upload with `100-continue`, chunked response with
extensions and trailers).

`tests/policy_fields.rs` covers the leading-empty-line limit, the two header-timeout
answers, deadlines against a client whose bytes are always ready (head, body and lingering
close), interim edits and the counted request-line grammar. The header-line rules are tested
byte by byte against one-shot delivery, and `tests/props.rs` checks that a head reads the
same however it is split, with small limits, the cutoff and both grammars. The cutoff and the
grammars judge only the bytes that arrive before a size limit is noticed. The behaviours these fields are
for (Apache skipping 2 empty lines and refusing 200; 408 after 20 s once the request line is
complete, silence before) are known from the captures described in `crates/rsh-lab`; the
published Apache profile sets the leading-empty-line limit among them. These tests are not a
comparison with Apache.

**Compared with real servers** (`tests/captured.rs`, `tests/fixtures/captured-*`, each with a
`PROVENANCE.md`): timed conversations with Apache httpd 2.4.72 and nginx 1.30.9, replayed
under a policy written from them. The engine writes the same bytes at the same times
(within 150 ms) for: the header and body timers of both (Apache's rate-dependent ones
included: `header_min_rate`, `body_min_rate` with their read waits and held-back line), the
silent and the 408 closes, nginx's keep-alive idle close; accepts and refuses the same
request lines (tab and space separators, version tokens up to `HTTP/300.0`, the versions
nginx answers 505, bare LF) at the same moment, the offending byte for nginx and the end of
the line for Apache (`partial.json`: 52 sends each, ended lines and unfinished ones, captured
directly from the reference containers); and sends `100 Continue` to the same requests. Neither server leaves
`100 Continue` out when the body came with the head; the two `skip` values of
`continue_when_body_arrived` are tested with made-up policies only and no captured server
needs them.

**Not verified**: nothing in this crate encodes a product's behaviour; every other limit,
cutoff and leftover action a product uses must come from Golden Lab captures. The non-HTTP
signatures are protocol record layouts, not product behaviour.

## Known gaps

* Request lines, where the grammar of a captured policy does not say what the server does:
  nginx reads an absolute-form target with its own `scheme://` grammar (for `GET foo HTTP/3`
  it answers 400, the engine 505); Apache refuses `GET *` and `GET foo` at the end of the line
  and both refuse some non-`GET` methods without a version (`PUT /`), which the engine serves;
  a line starting with `/` (no method) is sorted as non-HTTP by the engine before the Apache
  grammar sees it. Under the captured policies these also differ: percent escapes and `%00`
  in the target and a CR right after the method on nginx; a `#` in the target and a first byte
  0x7f on Apache.
* A client that stays but never reads may see the connection close up to 2 s later, and the
  byte budget of a departed client's requests has no test. Not compared with a capture.
* Input not yet delivered when a reset arrives is lost: the client never sends it. A request
  behind an `after: close`, `reset` or `hang` plan of a client that stayed is not read as a
  request (the recording has its bytes if they were read).
* Timeouts and delays use tokio's clock (`rsh_base::Env` has no timer); event timestamps use
  `Env`. Tests pause tokio's clock and use an `Env` that follows it.
* A minimum rate only extends its phase timeout by the bytes received (capped by
  `max_ms`). No rate is measured over a sliding window.
* Apache closes a connection that sends nothing after about 51 s, not after its 20 s header
  timer (the kernel hands it over late). `initial_idle` covers the silent connection; a first
  byte sent between 20 s and 51 s was not compared.
* nginx's answer to a request whose body it reads itself (a proxy or FastCGI location), and
  its body timer, were not captured: the lab's nginx serves static files.
* Half close is only seen when `half_close.detect_ms` gives it time to arrive after a
  complete request (or when a read already returned end of stream).
* The compiler (`rsh-lab`) derives the separator and method rules, `bare_lf`, the moment of
  refusal, `minor_leading_zeros` and `answer_on_deciding_byte`; not the version grammar
  (`version_prefix`, `version_pattern`) or `minor_max`. Those of the captured policies here
  were written by hand from the captures. Where the captures show that only SP separates the
  tokens, it also keeps control bytes out of the method, the target and the version, but not
  out of what follows the version: a tab behind a space there is accepted, and a compiled
  nginx bundle serves the page where nginx answers 400. The compile report names the rules no
  captured answer depends on.
  Apache: no probe of the lab corpus is answered before its request line has ended, so a
  bundle compiled from it judges every refusal at the end of the line. nginx: several are, so
  its bundle judges at the byte; but no probe sends an unfinished line with a version above 1,
  so `answer_on_deciding_byte` is not derived and such a line waits for the header timer.
* In a compiled bundle, a request line the grammar refuses, and a version token, that no
  captured route covers get the bundle's answer for a miss (a 404), not the server's 400 or
  505. That includes `HTTP/2.0` and `HTTP/3` sent without `Connection: close`: nginx answers
  505, the bundle 404.
* A bundle compiled from the lab corpus has no `header_min_rate` or `body_min_rate`: Apache's
  header timeout of 20 s, extended to 40 s by the data rate, becomes a flat 20 s, and the
  compile report does not say so.
* A compiled bundle answers a stalled `HEAD` with the body of the captured 408; Apache sends
  none. No `HEAD` stall is in the lab corpus.
* nginx closes a connection after 1,000 requests. A compiled bundle has that limit only when
  a capture reaches it, and no probe of the lab corpus does; with one, the last answer still
  says `Connection: keep-alive`.
* The grammars check bytes one at a time, without backtracking: in `version_pattern` each
  element takes as many bytes as its set and `max` allow. Chunk-size lines and trailers have
  no grammar.
* A header line rejected by its grammar is delivered with the cause `invalid_method_byte`
  (the cause of every early rejection); the first anomaly tells them apart.
* Signatures are looked for in the bytes read so far. When the first bytes of another
  protocol arrive in reads too short to recognise it (1 byte of TLS), the HTTP rules judge
  them first: a persona with `cutoff_on_invalid_method_byte` or request-line rules reports a
  bad byte, and `\x00 a\n` is a simple request. Read whole, they are `non_http`. Give both the
  same answer.
* `last_request.edits` work on the first 64 KiB of a raw payload.
* `After::Reset` is a true RST only through `serve_connection_with_abort` (the caller sets
  zero linger); `serve_connection` drops the stream.
* `Hang` neither reads nor writes; a lingering close reads and discards (counted, not kept).
* NTLM/Negotiate over HTTP are exposed as raw tokens (`authorizations`); driving the exchange
  through `TokenExchangeFactory` is the handler's job. Digest credentials are captured, not
  verified (`crackable` is `None`).
* The response parser reads HTTP/1 only; it does not decode content codings.
* No HTTP/2 (`PRI *` preface is reported as an anomaly), no compression.

## Running

```sh
cd crates/rsh-http
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The curl test skips itself when `/usr/bin/curl` is missing; no test needs the internet.
