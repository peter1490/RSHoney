# Compile

Profile `nginx-1.30.9`, 61 route(s), manifest ba0f36c77106.

Probes: class 176, exact 43, failed 1, parametric 13.

| proposal | family | members | accepted | reason | exceptions |
|---|---|---|---|---|---|
| class | `autoindex` | 6 | true | trained on 4 member(s); 2 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `deep` | 4 | false | http-class/deep-existing#0 answers differently from http-class/deep-200#0: first differing byte 9: "200 OK\\r\\nServer: nginx/1.30.9\\r\\nDate: Tue,…(+278 bytes)" vs "404 Not Found\\r\\nServer: nginx/1.30.9\\r\\nDat…(+254 bytes)"; generalised forms differ: "status: HTTP/1.1 200 OK" vs "status: HTTP/1.1 404 Not Found" |  |
| class | `header@GET` | 17 | true | trained on 11 member(s); 6 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `limits` | 5 | false | held-out http-class/path-4k is not predicted: m0/status : bytes differ at byte 0 (expected HTTP/1.1 404 Not Found\r\n, got HTTP/1.1 200 OK\r\n) |  |
| class | `limits path /` | 4 | true | trained on 3 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `normalise` | 43 | false | http-class/enc-pct-rtl#0 answers differently from http-class/dot-dot-above-root#0: first differing byte 11: "4 Not Found\\r\\nServer: nginx/1.30.9\\r\\nDate:…(+252 bytes)" vs "0 Bad Request\\r\\nServer: nginx/1.30.9\\r\\nDat…(+258 bytes)"; generalised forms differ: "status: HTTP/1.1 404 Not Found" vs "status: HTTP/1.1 400 Bad Request" |  |
| class | `notfound@GET` | 140 | true | trained on 92 member(s); 48 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 22: http-class/enc-pct-dot#0, http-class/enc-pct-letter#0, http-class/enc-pct-lower-hex#0, http-class/enc-pct-slash#0, http-class/enc-pct-dotdot#0, +17 |
| class | `query` | 11 | false | http-class/q-on-404#0 answers differently from http-class/q-simple#0: first differing byte 9: "404 Not Found\\r\\nServer: nginx/1.30.9\\r\\nDat…(+254 bytes)" vs "200 OK\\r\\nServer: nginx/1.30.9\\r\\nDate: Tue,…(+1565 bytes)"; generalised forms differ: "status: HTTP/1.1 404 Not Found" vs "status: HTTP/1.1 200 OK" |  |
| class | `query path /` | 9 | true | trained on 6 member(s); 3 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| parametric | `/{p}` | 23 | false | http-class/enc-pct-truncated#0 answers differently from http-class/enc-pct-rtl#0: first differing byte 11: "0 Bad Request\\r\\nServer: nginx/1.30.9\\r\\nDat…(+258 bytes)" vs "4 Not Found\\r\\nServer: nginx/1.30.9\\r\\nDate:…(+252 bytes)"; generalised forms differ: "status: HTTP/1.1 400 Bad Request" vs "status: HTTP/1.1 404 Not Found" |  |


Required persona facts:
- `admin_email`: persona fact admin_email
- `city`: persona fact city
- `content_mtime.epoch_hex`: persona fact content_mtime.epoch_hex
- `content_mtime.http_date`: persona fact content_mtime.http_date
- `content_mtime.nginx_autoindex`: persona fact content_mtime.nginx_autoindex
- `organisation`: persona fact organisation
- `phone`: persona fact phone
- `server_names`: persona fact server_names
- `site_title`: persona fact site_title
- `tagline`: persona fact tagline
- error: http-class/q-16k: placeholder rand.alnum:4096 straddles the request-target
