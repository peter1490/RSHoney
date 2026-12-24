# Provenance: timed conversations with Apache httpd 2.4.72

What the reference answered, byte for byte, and when. `tests/captured.rs` replays each
conversation against the engine under `policy.json`.

## Reference

| | |
|---|---|
| Lab reference | `httpd-2.4.72`, variant A (`lab/refs/httpd-2.4.72/`); `partial.json` from a container of the same image and configuration, asked directly on the container network |
| Image | `httpd:2.4.72-alpine@sha256:d56f7c9ec6781bb0b96170115dab2dc88bebfa6e24122594622af19877fc3175` (`Server version: Apache/2.4.72 (Unix)`) |
| Configuration | the lab's: `mod_reqtimeout` loaded, no `RequestReadTimeout` and no `Timeout` directive |
| Host of the lab | Linux x86_64, Docker |
| Captured (UTC) | 2026-12-23, 19:22 to 19:28; `partial.json` 2026-12-24, 04:27, its cases `line-method-only` and `line-method-space` 12:22 (a new container of the same image and configuration; the same two cases of `partial_cases`, appended) |

## Commands

```sh
lab/up.sh httpd-2.4.72
python3 crates/rsh-http/tests/fixtures/capture_timed.py httpd 127.0.0.1:18040 OUT requestline expect timers
lab/down.sh httpd-2.4.72
# partial.json: the same script against the container of the reference
python3 crates/rsh-http/tests/fixtures/capture_timed.py httpd CONTAINER:80 OUT partial
```

One run of each case. `head-plus-40000-at-1s` was run a second time (first with 100-byte
header lines, which met the field count limit) and the second run is the one kept.

## Files

| File | What it shows |
|---|---|
| `requestline.json` | which request lines are accepted: separators, trailing bytes, version tokens |
| `partial.json` | when a request line is judged: one send each without a header block, ended or not, then 3 s of waiting |
| `expect.json` | `100 Continue` with the body sent with the head, later, or in two parts |
| `timers.json` | when a head or a body is given up, answered 408 or closed silently |

## `policy.json`

Not captured: written from the conversations here, and checked by replaying them.

| Field | Value | From |
|---|---|---|
| `timeouts.header` | 20000 ms, delegate | `head-request-line-and-host` (408 at 20.1 s), `head-partial-request-line` (close at 20.0 s) |
| `timeouts.header_before_request_line` | close | the unfinished request lines are closed without a byte |
| `timeouts.header_min_rate` | 500 B/s | `head-plus-500-at-1s` (21.1 s), `head-plus-5000-at-1s` (30.1 s) |
| … `max_ms` | 40000 | `head-plus-40000-at-1s` (40.0 s) |
| … `min_read_wait_ms` | 1000 | `head-byte-per-second` (21.0 s), `head-byte-at-19900-end-at-20400` (408 at 20.4 s) |
| … `max_read_wait_ms` | 60000 | the body cases below; no head case reaches it |
| … `hold_back_unterminated_line` | true | `head-unfinished-line-5000` (20.1 s, not 30 s) and `…-then-byte` (30.1 s) |
| `timeouts.body` | 20000 ms, delegate | `body-short` (408 at 20.0 s) |
| `timeouts.body_min_rate` | 500 B/s, read wait 1000 to 60000 ms, no total limit | `body-750-at-1s`, `body-with-head-5000`, `body-complete-at-20400`, `body-50000-at-1s-then-silence` (61.1 s: 60 s after the last byte, which a total limit of 61 s would also explain) |
| `timeouts.initial_idle` | 51400 ms | `silent-connection` (51.4 s) |
| `timeouts.keepalive_idle` | 5000 ms | not in these files: the lab corpus capture (`http-core/keepalive-timeout`) |
| `non_http.request_line_rules` | method `tchar`, one SP, no control byte in target, nothing after the version, version exactly `HTTP/`[1-9]`.`[0-9], a line ending after the method is refused | `requestline.json`, `partial.json` (`line-*`, `line-method-only` for the last) |
| … `reject_at_line_end` | true | no unfinished line is answered (`partial.json` `open-*`) |
| … `bare_lf` | false | `line-bare-lf`, `line-bare-lf-first` (400) |
| `interim` | `100 Continue` to HTTP/1.1 requests declaring a body | `expect.json` |

## Differences from the engine

- A connection that sends nothing is closed after 51 s, not after the 20 s of the header
  timer: the kernel hands the connection to the server late (deferred accept). The engine
  has `initial_idle` only, so a first byte sent between 20 s and 51 s is timed from that
  byte here and was not captured for Apache.
- An unfinished line longer than 8000 bytes was not captured.
- HTTP/0.9: the reference serves `GET /` without a version and refuses `HEAD /` and `PUT /`
  (400); the engine serves any method.
- The target is not checked for its form: the reference refuses `GET *` and `GET foo` when the
  line ends, the engine takes them.
- A line that starts with `/` (no method) is sorted as non-HTTP by the engine's sniffing
  before the grammar sees it, and may be answered differently.
- A `#` in the target and a first byte 0x7f also differ (review of 2026-12-24, not in the
  fixtures).
