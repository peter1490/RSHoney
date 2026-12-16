# Compile

Profile `nginx-1.30.9`, 62 route(s), manifest 3db7b67961f5.

Probes: class 11, exact 104, failed 33, skipped 1.

| proposal | family | members | accepted | reason | exceptions |
|---|---|---|---|---|---|
| class | `framing@POST` | 18 | false | http-malformed/te-xchunked#0 answers differently from http-malformed/chunk-upper-hex#0: first differing byte 9: "501 Not Implemented\\r\\nServer: nginx/1.30.…(+272 bytes)" vs "405 Not Allowed\\r\\nServer: nginx/1.30.9\\r\\nD…(+260 bytes)"; generalised forms differ: "status: HTTP/1.1 501 Not Implemented" vs "status: HTTP/1.1 405 Not Allowed" |  |
| class | `headers` | 25 | false | http-malformed/te-identity#0 answers differently from http-malformed/header-utf8-value#0: first differing byte 9: "501 Not Implemented\\r\\nServer: nginx/1.30.…(+272 bytes)" vs "200 OK\\r\\nServer: nginx/1.30.9\\r\\nDate: Tue,…(+1565 bytes)"; generalised forms differ: "status: HTTP/1.1 501 Not Implemented" vs "status: HTTP/1.1 200 OK" |  |
| class | `limits@GET@no-version` | 4 | true | trained on 3 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `request-line@GET` | 18 | false | http-malformed/uri-nul#0 answers differently from http-malformed/version-trailing-space#0: first differing byte 9: "400 Bad Request\\r\\nServer: nginx/1.30.9\\r\\nD…(+260 bytes)" vs "200 OK\\r\\nServer: nginx/1.30.9\\r\\nDate: Tue,…(+1565 bytes)"; generalised forms differ: "status: HTTP/1.1 400 Bad Request" vs "status: HTTP/1.1 200 OK" |  |
| class | `request-line@GET path /` | 7 | true | trained on 5 member(s); 2 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 2: http-malformed/header-value-8k#0, http-malformed/headers-total-40k#0 |
| parametric | `/{p}` | 38 | false | http-malformed/te-identity#0 answers differently from http-malformed/header-utf8-value#0: first differing byte 9: "501 Not Implemented\\r\\nServer: nginx/1.30.…(+272 bytes)" vs "200 OK\\r\\nServer: nginx/1.30.9\\r\\nDate: Tue,…(+1565 bytes)"; generalised forms differ: "status: HTTP/1.1 501 Not Implemented" vs "status: HTTP/1.1 200 OK" |  |

- flow (connection-policy): keep-alive idle timeout 5007 ms (shortest gap from the last response byte to the server's FIN in http-malformed/chunk-no-last)

Required persona facts:
- `admin_email`: persona fact admin_email
- `city`: persona fact city
- `content_mtime.epoch_hex`: persona fact content_mtime.epoch_hex
- `content_mtime.http_date`: persona fact content_mtime.http_date
- `organisation`: persona fact organisation
- `phone`: persona fact phone
- `server_names`: persona fact server_names
- `site_title`: persona fact site_title
- `tagline`: persona fact tagline
- error: http-malformed/get-body-no-length: 2 response messages for 1 requests (interim 1xx responses or unsolicited data have no runtime form)
- error: http-malformed/nmap-null: the probe sends no complete request
- error: http-malformed/nmap-genericlines: the probe sends no complete request
- error: http-malformed/nmap-help: 1 response messages for 0 requests (interim 1xx responses or unsolicited data have no runtime form)
- error: http-malformed/nmap-x11probe: 1 response messages for 0 requests (interim 1xx responses or unsolicited data have no runtime form)
- error: http-malformed/nmap-ldapsearchreq: 1 response messages for 0 requests (interim 1xx responses or unsolicited data have no runtime form)
- error: http-malformed/nmap-ldapbindreq: 1 response messages for 0 requests (interim 1xx responses or unsolicited data have no runtime form)
- error: http-malformed/nmap-landesk-rc: 1 response messages for 0 requests (interim 1xx responses or unsolicited data have no runtime form)
- error: http-malformed/nmap-ncp: 1 response messages for 0 requests (interim 1xx responses or unsolicited data have no runtime form)
- error: http-malformed/nmap-javarmi: 1 response messages for 0 requests (interim 1xx responses or unsolicited data have no runtime form)
- error: http-malformed/nmap-giop: 1 response messages for 0 requests (interim 1xx responses or unsolicited data have no runtime form)
- error: http-malformed/bare-cr: 1 response messages for 0 requests (interim 1xx responses or unsolicited data have no runtime form)
- error: http-malformed/empty-request: the probe sends no complete request
- error: http-malformed/request-line-8k: two placeholders in one path segment
- error: http-malformed/request-line-9k: two placeholders in one path segment
- error: http-malformed/request-line-70k: placeholder rand.alnum:4096 straddles the request-target
- error: http-malformed/idle-no-request: the probe sends no complete request
- error: http-malformed/partial-request-line: the probe sends no complete request
- error: http-malformed/partial-headers: the probe sends no complete request
- error: http-malformed/rst-after-partial: the probe sends no complete request
- error: http-malformed/rtsp-describe: placeholder target.addr in the request-target has no route pattern
- error: http-malformed/sip-options: placeholder target.addr in the request-target has no route pattern
- error: http-malformed/header-name-8k: identical requests are answered differently (as route http-malformed.header-value-8k.0 answering header-value-8k#0) and neither a request feature nor the previous request of the connection explains it (request values that hold a reference-specific value are not usable: a condition cannot compare with a fact)
- error: http-malformed/header-value-4k: identical requests are answered differently (as route http-malformed.header-value-8k.0 answering header-value-8k#0) and neither a request feature nor the previous request of the connection explains it (request values that hold a reference-specific value are not usable: a condition cannot compare with a fact)
- error: http-malformed/header-count-100: identical requests are answered differently (as route http-malformed.header-value-8k.0 answering header-value-8k#0) and neither a request feature nor the previous request of the connection explains it (request values that hold a reference-specific value are not usable: a condition cannot compare with a fact)
- error: http-malformed/header-count-99: identical requests are answered differently (as route http-malformed.header-value-8k.0 answering header-value-8k#0) and neither a request feature nor the previous request of the connection explains it (request values that hold a reference-specific value are not usable: a condition cannot compare with a fact)
- error: http-malformed/version-http09-explicit: identical requests are answered differently (as route http-malformed.version-http12.0 answering version-http12#0) and neither a request feature nor the previous request of the connection explains it (request values that hold a reference-specific value are not usable: a condition cannot compare with a fact)
- error: http-malformed/version-lowercase: identical requests are answered differently (as route http-malformed.version-http12.0 answering version-http12#0) and neither a request feature nor the previous request of the connection explains it (request values that hold a reference-specific value are not usable: a condition cannot compare with a fact)
- error: http-malformed/version-garbage: identical requests are answered differently (as route http-malformed.version-http12.0 answering version-http12#0) and neither a request feature nor the previous request of the connection explains it (request values that hold a reference-specific value are not usable: a condition cannot compare with a fact)
- error: http-malformed/version-no-minor: identical requests are answered differently (as route http-malformed.version-http12.0 answering version-http12#0) and neither a request feature nor the previous request of the connection explains it (request values that hold a reference-specific value are not usable: a condition cannot compare with a fact)
- error: http-malformed/version-leading-zero: identical requests are answered differently (as route http-malformed.version-http12.0 answering version-http12#0) and neither a request feature nor the previous request of the connection explains it (request values that hold a reference-specific value are not usable: a condition cannot compare with a fact)
- error: http-malformed/tab-separator: identical requests are answered differently (as route http-malformed.version-http12.0 answering version-http12#0) and neither a request feature nor the previous request of the connection explains it (request values that hold a reference-specific value are not usable: a condition cannot compare with a fact)
- error: http-malformed/chunk-no-last: identical requests are answered differently (as route http-malformed.te-chunked-case.0 answering te-chunked-case#0) and neither a request feature nor the previous request of the connection explains it (request values that hold a reference-specific value are not usable: a condition cannot compare with a fact)
- warning: 11 probe(s) dropped (partial compile)
- warning: latency class timeout merged into request-line: the same answer, and no request feature tells http-malformed/slowloris-5s#0 from http-malformed/version-http12#0
