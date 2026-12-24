# Provenance: timed conversations with nginx 1.30.9

What the reference answered, byte for byte, and when. `tests/captured.rs` replays each
conversation against the engine under `policy.json`.

## Reference

| | |
|---|---|
| Lab reference | `nginx-1.30.9`, variant A (`lab/refs/nginx-1.30.9/`); `partial.json` from a container of the same image and configuration, asked directly on the container network |
| Image | `nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce` (`nginx/1.30.9`) |
| Configuration | the lab's (`nginx -T`: `keepalive_timeout 65`) |
| Host of the lab | Linux x86_64, Docker |
| Captured (UTC) | 2026-12-23, 19:22 to 19:28; `partial.json` 2026-12-24, 04:27, its cases `line-method-only` and `line-method-space` 12:22 (a new container of the same image and configuration; the same two cases of `partial_cases`, appended) |

## Commands

```sh
lab/up.sh nginx-1.30.9
python3 crates/rsh-http/tests/fixtures/capture_timed.py nginx 127.0.0.1:18000 OUT requestline expect timers
lab/down.sh nginx-1.30.9
# partial.json: the same script against the container of the reference
python3 crates/rsh-http/tests/fixtures/capture_timed.py nginx CONTAINER:80 OUT partial
```

One run of each case.

## Files

| File | What it shows |
|---|---|
| `requestline.json` | which request lines are accepted: separators, trailing bytes, version tokens |
| `partial.json` | when a request line is judged: one send each without a header block, ended or not, then 3 s of waiting |
| `expect.json` | `100 Continue` with the body sent with the head, later, or in two parts |
| `timers.json` | when a head or a body is given up |

## `policy.json`

Not captured: written from the conversations here, and checked by replaying them.

| Field | Value | From |
|---|---|---|
| `timeouts.header` | 60000 ms, close | `head-partial-request-line`, `head-request-line-and-host`, `head-header-every-10s` (60.0 s: arriving lines do not extend it) |
| `timeouts.header_start` | accept | `head-first-byte-at-30s` (closed at 60.0 s) |
| `timeouts.initial_idle` | 60000 ms | `silent-connection` |
| `timeouts.keepalive_idle` | 65000 ms | `keep-alive-idle` |
| `non_http.request_line_rules` | method `A`-`Z`, `_`, `-`; only SP separates (repeated and trailing SP read); target starts with a letter or `/`; version `HTTP/`, a major number from 1 to 9 first, a minor number up to 999; CR must be followed by LF; a line ending after the method is refused | `requestline.json`, `partial.json` (`line-method-only`, `line-method-space` for the last); refused at the offending byte (`open-*` answered without a line end) |
| `parse.version` | up to 3 digits, no leading zeros in the major number, leading zeros and values to 999 in the minor one | `partial.json` (`line-http-1-01`, `-000001`, `-999`, `-1000`), `requestline.json` |
| … `major_decides_above` 1, `answer_on_deciding_byte` | 505 at the digit that takes the major number above 1 | `requestline.json` (`HTTP/2.0x`, `HTTP/3x`, `HTTP/9.9`), `partial.json` (`open-http-3`, `-2`, `-10`) |
| `interim` | `100 Continue` to HTTP/1.1 requests whose body nginx goes on to read | `expect.json` |

`expect.json`: the lab's nginx serves static files, so a POST is answered 405 (or 404) on
the head and gets no `100 Continue`; no capture here shows nginx reading a POST body.

`capture_timed.py` waits and sends on the client's clock; the times of the files of
2026-12-23 include the gateway.

## Differences from the engine

- A target in absolute form is read by nginx with its own grammar (`scheme://`): for
  `GET foo HTTP/3` it answers 400 at the target, the engine 505 at the version; in
  `GET  HTTP/1.9` it may take `HTTP/1.9` as the target.
- HTTP/0.9: nginx refuses `PUT /` without a version (400); the engine serves any method.
- Percent escapes and `%00` in the target and a CR right after the method also differ (review
  of 2026-12-24, not in the fixtures).
