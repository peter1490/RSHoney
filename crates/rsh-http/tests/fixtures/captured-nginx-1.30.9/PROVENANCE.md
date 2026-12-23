# Provenance: timed conversations with nginx 1.30.9

What the reference answered, byte for byte, and when. `tests/captured.rs` replays each
conversation against the engine under `policy.json`.

## Reference

| | |
|---|---|
| Lab reference | `nginx-1.30.9`, variant A (`lab/refs/nginx-1.30.9/`), published through its socat gateway |
| Image | `nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce` (`nginx/1.30.9`) |
| Configuration | the lab's (`nginx -T`: `keepalive_timeout 65`) |
| Host of the lab | Linux x86_64, Docker |
| Captured (UTC) | 2026-12-23, 19:22 to 19:28 |

## Commands

```sh
lab/up.sh nginx-1.30.9
python3 crates/rsh-http/tests/fixtures/capture_timed.py nginx 127.0.0.1:18000 OUT requestline expect timers
lab/down.sh nginx-1.30.9
```

One run of each case.

## `policy.json`

Not captured: written from the conversations here, and checked by replaying them.

| Field | Value | From |
|---|---|---|
| `timeouts.header` | 60000 ms, close | `head-partial-request-line`, `head-request-line-and-host`, `head-header-every-10s` (60.0 s: arriving lines do not extend it) |
| `timeouts.header_start` | accept | `head-first-byte-at-30s` (closed at 60.0 s) |
| `timeouts.initial_idle` | 60000 ms | `silent-connection` |
| `timeouts.keepalive_idle` | 65000 ms | `keep-alive-idle` |
| `non_http.request_line_rules` | method `tchar`, only SP separates (repeated and trailing SP read), no control byte in target or version | `requestline.json` |
| `parse.version` | up to 3 digits, no leading zeros, a major number above 1 read whatever follows | `requestline.json` (505 for `HTTP/2.0x`, `HTTP/3x`, `HTTP/9.9`) |
| `interim` | `100 Continue` to HTTP/1.1 requests whose body nginx goes on to read | `expect.json` |

`expect.json`: the lab's nginx serves static files, so a POST is answered 405 (or 404) on
the head and gets no `100 Continue`; no capture here shows nginx reading a POST body.

`capture_timed.py` waits and sends on the client's clock; times include the gateway.
