# Provenance: what nuclei 3.11.1 sends for the constructs the template reader expands

* `templates/`: written for this capture (not from nuclei-templates). Each path of a request
  names the template and the construct it probes (`/rsh/h19`: the nineteenth helper).
* `requests.jsonl`: every request nuclei 3.11.1 sent when it ran each of those templates
  alone, recorded byte for byte by a listener (`capture/listen.py`) on an internal Docker
  network: `WORK=<scratch> capture/reader.sh`, 2026-12-24 (UTC). 128 requests, one line
  each: `template` (which was running), `head` (request line and headers, one character per
  byte) and `body` (hex). The `User-Agent` values are nuclei's random ones.
* The two requests of `rsh-reader-unsafe` end without the empty line: nuclei sends an
  `unsafe` request as written, and these templates have none.

Images: `rshlab/webtools:whatweb0.6.4-nuclei3.11.1` (nuclei 3.11.1) and
`python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f`.

What the capture shows, and `tests/captured_reader.rs` holds the reader to:

| Construct | On the wire |
|---|---|
| `url_encode`, `urlencode` | letters, digits and `-_.!~*'()` unchanged, space `%20`, the rest `%XX` in upper case (h01 to h03, h23, h28, h30, h31) |
| backslash in a helper's string | only the backslash is dropped (h04, h05) |
| `{{1+2}}`, `{{'abc'}}`, `{{'lit'+'eral'}}` | sent as written: no function and no variable (h13, h14, s04, s05) |
| `to_upper`, `reverse` | by character, not by byte (h25, h26) |
| raw request line | cut at the first space; `#` and what follows dropped; a second `HTTP/1.1` gone with it; `HTTP/1.0` sent as 1.1; unsafe requests as written (r01 to r07, u01, u02) |
| query | parameters of one name brought together; `?a=&b=1` sent as `?a&b=1`; empty parameters dropped (s01, s02, t01, t08) |
| `path:` requests | spaces `%20` in the path and `+` in the query; `#` and what follows dropped, also from a payload value (p06, p11, p14, p16, v01) |
| raw bodies | lines end in CR LF (b02 to b04) |
| headers | those of the template, then nuclei's `Accept`, `Accept-Language`, `Accept-Encoding`, `Connection` and a random `User-Agent`; a `Transfer-Encoding: chunked` of a raw request is not sent, the body goes with a `Content-Length` (c01) |
| a `?` with nothing after it (`/a?`, `/a?&`, `/a?&&`) | not sent, in `path:` requests and raw ones, unsafe ones included (q01 to q07, u03) |
| a percent escape of the path that is not one (`%u002e`, `%zz`, `100%`, `%%32%65`) | every `%` of the path is written `%25`; the query is sent as written, and a path whose escapes are all valid is not changed (e01 to e11) |
