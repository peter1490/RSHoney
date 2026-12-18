# Compile

Profile `apache-httpd-2.4.72`, 361 route(s), manifest ed119028c6c6.

Probes: class 24, exact 276, parametric 90, skipped 19.

| proposal | family | members | accepted | reason | exceptions |
|---|---|---|---|---|---|
| class | `absolute-uri` | 8 | false | http-core/absolute-uri-ftp#0 answers differently from http-core/absolute-uri-no-path#0: first differing byte 9: "400 Bad Request\\r\\nDate: Thu, 17 Dec 2026 …(+520 bytes)" vs "200 OK\\r\\nDate: Thu, 17 Dec 2026 11:29:01 …(+1593 bytes)"; generalised forms differ: "status: HTTP/1.1 400 Bad Request" vs "status: HTTP/1.1 200 OK" |  |
| class | `absolute-uri path /` | 3 | false | held-out http-core/absolute-uri-host-missing is not predicted: m0/status : bytes differ at byte 0 (expected HTTP/1.1 400 Bad Request\r\n, got HTTP/1.1 200 OK\r\n) |  |
| class | `dir-redirect` | 3 | false | http-core/get-dir-no-slash-query#0 answers differently from http-core/get-dir-no-slash#0: first differing byte 166: "?x=1\\r\\nContent-Length: 402\\r\\nConnection: c…(+455 bytes)" vs "\\r\\nContent-Length: 398\\r\\nConnection: close…(+447 bytes)"; generalised forms differ: "- raw: 'Location: http://${v2}${req.path}/?x=1'" vs "- raw: 'Location: http://${v2}${req.path}/'" |  |
| class | `notfound@GET` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 64: http-core/get-index-html#0, http-core/get-about#0, http-core/get-contact#0, http-core/get-robots#0, http-core/get-favicon#0, +59 |
| class | `range@GET` | 13 | false | http-core/range-unsatisfiable#0 answers differently from http-core/range-invalid#0: first differing byte 9: "416 Requested Range Not Satisfiable\\r\\nDat…(+607 bytes)" vs "200 OK\\r\\nDate: Thu, 17 Dec 2026 11:28:51 …(+306 bytes)"; generalised forms differ: "status: HTTP/1.1 416 Requested Range Not Satisfiable" vs "status: HTTP/1.1 200 OK" |  |
| class | `range@GET path /robots.txt` | 11 | false | http-core/range-unsatisfiable#0 answers differently from http-core/range-invalid#0: first differing byte 9: "416 Requested Range Not Satisfiable\\r\\nDat…(+607 bytes)" vs "200 OK\\r\\nDate: Thu, 17 Dec 2026 11:28:51 …(+306 bytes)"; generalised forms differ: "status: HTTP/1.1 416 Requested Range Not Satisfiable" vs "status: HTTP/1.1 200 OK" |  |
| class | `root@GET` | 4 | false | http-core/get-root-minimal#0 answers differently from http-core/get-root-query#0: first differing byte 46: "48 GMT\\r\\nServer: Apache/2.4.72 (Unix) Ope…(+1537 bytes)" vs "51 GMT\\r\\nServer: Apache/2.4.72 (Unix) Ope…(+1556 bytes)"; generalised forms differ: "- raw: 'Content-Type: text/html'" vs "- raw: 'Connection: close'" |  |
| class | `static` | 14 | false | http-core/get-favicon#0 answers differently from http-core/get-dir-index#0: first differing byte 152: "47e-64cf896087140\"\\r\\nAccept-Ranges: bytes…(+1223 bytes)" vs "3bc-64cf896087140\"\\r\\nAccept-Ranges: bytes…(+1025 bytes)"; generalised forms differ: "- raw: 'ETag: \"47e-${v3}\"'" vs "- raw: 'ETag: \"3bc-${v3}\"'" |  |
| class | `autoindex` | 6 | false | http-class/autoindex-pattern#0 answers differently from http-class/autoindex-format#0: first differing byte 115: "424\\r\\nConnection: close\\r\\nContent-Type: te…(+454 bytes)" vs "510\\r\\nConnection: close\\r\\nContent-Type: te…(+540 bytes)"; generalised forms differ: "blob: ca47e3009113dfbcf01f8466ae3026e35eedae29ee9d83d8099174fbdbf8bcd1" vs "blob: 8174fff302f44c35ba15c4cb2d83e85506d31c496b6798317d2fb6f52e63837c" |  |
| class | `deep` | 4 | false | http-class/deep-existing#0 answers differently from http-class/deep-200#0: first differing byte 9: "200 OK\\r\\nDate: Thu, 17 Dec 2026 11:48:02 …(+306 bytes)" vs "404 Not Found\\r\\nDate: Thu, 17 Dec 2026 11…(+488 bytes)"; generalised forms differ: "status: HTTP/1.1 200 OK" vs "status: HTTP/1.1 404 Not Found" |  |
| class | `header@GET` | 17 | true | trained on 11 member(s); 6 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 13: http-core/get-root-minimal#0, http-core/get-root-curl#0, http-core/host-empty#0, http-core/host-port-empty#0, http-core/host-port-invalid#0, +8 |
| class | `limits@GET` | 5 | false | held-out http-class/path-4k is not predicted: m0/status : bytes differ at byte 0 (expected HTTP/1.1 403 Forbidden\r\n, got HTTP/1.1 404 Not Found\r\n) |  |
| class | `limits@GET path /` | 4 | true | trained on 3 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 1: http-class/q-fragment#0 |
| class | `normalise` | 43 | false | http-class/enc-pct-rtl#0 answers differently from http-class/dot-dot-above-root#0: first differing byte 11: "4 Not Found\\r\\nDate: Thu, 17 Dec 2026 11:4…(+486 bytes)" vs "0 Bad Request\\r\\nDate: Thu, 17 Dec 2026 11…(+518 bytes)"; generalised forms differ: "status: HTTP/1.1 404 Not Found" vs "status: HTTP/1.1 400 Bad Request" |  |
| class | `notfound@GET` | 140 | false | http-class/scan-htaccess#0 answers differently from http-class/ext-action#0: first differing byte 11: "3 Forbidden\\r\\nDate: Thu, 17 Dec 2026 11:4…(+489 bytes)" vs "4 Not Found\\r\\nDate: Thu, 17 Dec 2026 11:4…(+486 bytes)"; generalised forms differ: "status: HTTP/1.1 403 Forbidden" vs "status: HTTP/1.1 404 Not Found" |  |
| class | `query` | 11 | false | http-class/q-on-404#0 answers differently from http-class/q-simple#0: first differing byte 9: "404 Not Found\\r\\nDate: Thu, 17 Dec 2026 11…(+488 bytes)" vs "200 OK\\r\\nDate: Thu, 17 Dec 2026 11:48:02 …(+1593 bytes)"; generalised forms differ: "status: HTTP/1.1 404 Not Found" vs "status: HTTP/1.1 200 OK" |  |
| class | `query path /` | 9 | false | http-class/q-fragment#0 answers differently from http-class/q-simple#0: first differing byte 9: "400 Bad Request\\r\\nDate: Thu, 17 Dec 2026 …(+520 bytes)" vs "200 OK\\r\\nDate: Thu, 17 Dec 2026 11:48:02 …(+1593 bytes)"; generalised forms differ: "status: HTTP/1.1 400 Bad Request" vs "status: HTTP/1.1 200 OK" |  |
| parametric | `/{p}` | 83 | false | http-core/host-ipv6-unbracketed#0 answers differently from http-core/host-port-mismatch#0: first differing byte 9: "400 Bad Request\\r\\nDate: Thu, 17 Dec 2026 …(+519 bytes)" vs "200 OK\\r\\nDate: Thu, 17 Dec 2026 11:29:01 …(+1593 bytes)"; generalised forms differ: "status: HTTP/1.1 400 Bad Request" vs "status: HTTP/1.1 200 OK" |  |
| parametric | `/{p}` | 4 | false | http-core/head-root#0 answers differently from http-core/head-404#0: first differing byte 9: "200 OK\\r\\nDate: Thu, 17 Dec 2026 11:28:51 …(+213 bytes)" vs "404 Not Found\\r\\nDate: Thu, 17 Dec 2026 11…(+123 bytes)"; generalised forms differ: "status: HTTP/1.1 200 OK" vs "status: HTTP/1.1 404 Not Found" |  |
| parametric | `/{p}` | 7 | false | http-core/post-expect-100#0 answers differently from http-core/post-static#0: first differing byte 153: "64-64cf896087140\"\\r\\nAccept-Ranges: bytes\\r…(+1449 bytes)" vs "f-64cf896087140\"\\r\\nAccept-Ranges: bytes\\r\\n…(+162 bytes)"; generalised forms differ: "- raw: 'ETag: \"564-${v3}\"'" vs "- raw: 'ETag: \"5f-${v3}\"'" |  |
| parametric | `/{p}` | 51 | false | http-class/enc-pct-truncated#0 answers differently from http-class/scan-graphql#0: first differing byte 11: "0 Bad Request\\r\\nDate: Thu, 17 Dec 2026 11…(+518 bytes)" vs "4 Not Found\\r\\nDate: Thu, 17 Dec 2026 11:4…(+486 bytes)"; generalised forms differ: "status: HTTP/1.1 400 Bad Request" vs "status: HTTP/1.1 404 Not Found" |  |

Exceptions excluded from their rule (the rule refuses these request shapes):

- `notfound@GET`: path contains "/as" (covers 7: http-core/get-css#0, http-core/get-js#0, http-core/get-svg#0, http-core/ae-gzip#0, http-core/ae-br#0)
- `notfound@GET`: path contains "ds/" (covers 6: http-core/get-csv#0, http-core/get-txt#0, http-core/get-autoindex#0, http-core/get-autoindex-sub#0, http-core/ims-on-dir#0)
- `notfound@GET`: path one of "/%2e%2e/robots.txt", "/%72obots.txt", "/%zz", "/.well-known/security.txt", "/about.html", "/contact.html", "/docs", "/docs/", "/docs/%2E%2E/robots.txt", "/docs/%2e%2e/robots.txt", "/docs/%u002e%u002e/robots.txt", "/docs/.%2e/robots.txt", "/docs/getting-started.html", "/downloads", "/favicon.ico", "/index.html", "/robots%2etxt", "/robots.txt", "/sitemap.xml" (covers 51: http-core/get-index-html#0, http-core/get-about#0, http-core/get-contact#0, http-core/get-robots#0, http-core/get-favicon#0)

- flow (history): route http-core.keepalive-two.1 answers only in state after-http-core-keepalive-two-0
- flow (history): route http-core.pipeline-two.1 answers only in state after-http-core-pipeline-two-0
- flow (connection-policy): limits.max_request_line = 8115 bytes (largest accepted 8115, smallest refused 16403: HTTP/1.1 414 Request-URI Too Long from http-class/q-16k); the answer is the route of the limit anomaly
- flow (connection-policy-unknown): limits.max_header_line: no refusal observed (largest accepted 2062 bytes); engine default 16384
- flow (connection-policy-unknown): limits.max_head: no refusal observed (largest accepted 8280 bytes); engine default 65536
- flow (connection-policy-unknown): limits.max_headers: no refusal observed (largest accepted 14 header lines); engine default 200
- flow (connection-policy-unknown): limits.line_cutoff and limits.count_terminator: not observable (every oversized line was sent in one write and the sizes only bracket the limit); engine defaults (exceeded, terminator counted)
- flow (connection-policy-unknown): non_http.request_line_rules: no request answered before its head ended
- flow (connection-policy-unknown): parse.version: no non-canonical version token captured
- flow (connection-policy-unknown): timeouts.initial_idle: no connection without a request was closed by the reference
- flow (connection-policy-unknown): timeouts.header: no incomplete head was closed by the reference
- flow (connection-policy): linger: when unread, FIN first, then read and discard for at most 1 ms: the reference sent FIN within 1 ms of its answer while client bytes were unread (http-class/q-16k, http-core/h2-prior-knowledge, http-core/pipeline-120); how long it would keep reading a client that goes on sending is not observable through the lab gateway
- flow (connection-policy): max_requests = 101 (the reference answered 101 of more complete requests, then closed: http-core/pipeline-120)
- flow (connection-policy-unknown): half_close: no request followed by a client half close was captured
- flow (counted-value): `Keep-Alive: timeout=#, max=#`: a number equal to 100 − 1 × (request position − 1) in all 107 answers (100 positions, 1–100): ${request_count(offset=100, step=-1)}
- flow (connection-policy): last_request: the answer to request 101 is the previous answer with remove Keep-Alive, set Connection: close (http-core/pipeline-120), then the connection closes
- flow (connection-policy): keep-alive idle timeout 5005 ms (shortest gap from the last response byte to the server's FIN in http-core/keepalive-timeout)
- flow (connection-policy): interim 100 Continue for Expect: 100-continue (requests declaring a body, version HTTP/1.1 and later) from http-core/post-expect-100

Required persona facts:
- `admin_email`: persona fact admin_email
- `canonical_host`: host name the reference names without reading it from the request
- `city`: persona fact city
- `content_mtime.epoch_us_hex`: persona fact content_mtime.epoch_us_hex
- `content_mtime.http_date`: persona fact content_mtime.http_date
- `domain`: persona fact domain
- `organisation`: persona fact organisation
- `phone`: persona fact phone
- `server_names`: persona fact server_names
- `site_title`: persona fact site_title
- `tagline`: persona fact tagline
- warning: latency class host-addr merged into keepalive-default-11: the same answer, and no request feature tells http-core/host-addr#0 from http-core/keepalive-default-11#1
- warning: latency class host-duplicate-same merged into host-duplicate: the same answer, and no request feature tells http-core/host-duplicate-same#0 from http-core/host-duplicate#0
- warning: latency class host-long merged into host-random: the same answer, and no request feature tells http-core/host-long#0 from http-core/host-random#0
- warning: latency class static merged into pipeline-head-get: the same answer, and no request feature tells http-core/get-robots#0 from http-core/pipeline-head-get#1
- warning: latency class timeout merged into keepalive-two: the same answer, and no request feature tells http-core/keepalive-timeout#0 from http-core/keepalive-two#0
- warning: latency class pipeline-three merged into pipeline-two: the same answer, and no request feature tells http-core/pipeline-three#0 from http-core/pipeline-two#0
- warning: latency class pipeline-three merged into keepalive-default-11: the same answer, and no request feature tells http-core/pipeline-three#2 from http-core/keepalive-default-11#1
