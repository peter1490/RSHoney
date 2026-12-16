# Compile

Profile `nginx-1.28.3`, 149 route(s), manifest 910b435dd1a7.

Probes: class 3, exact 154, skipped 19.

| proposal | family | members | accepted | reason | exceptions |
|---|---|---|---|---|---|
| class | `absolute-uri` | 8 | false | http-core/absolute-uri-other-host#0 answers differently from http-core/absolute-uri-no-path#0: first differing byte 95: "plain\\r\\nContent-Length: 95\\r\\nLast-Modified…(+192 bytes)" vs "html\\r\\nContent-Length: 1380\\r\\nLast-Modifie…(+1479 bytes)"; generalised forms differ: "- raw: 'Content-Type: text/plain'" vs "- raw: 'Content-Type: text/html'" |  |
| class | `absolute-uri path /` | 3 | false | held-out http-core/absolute-uri-host-missing is not predicted: m0/status : bytes differ at byte 0 (expected HTTP/1.1 400 Bad Request\r\n, got HTTP/1.1 200 OK\r\n) |  |
| class | `dir-redirect` | 3 | false | http-core/get-dir-no-slash-query#0 answers differently from http-core/get-dir-no-slash#0: first differing byte 189: "?x=1\\r\\nConnection: close\\r\\n\\r\\n<html>\\r\\n<head…(+156 bytes)" vs "\\r\\nConnection: close\\r\\n\\r\\n<html>\\r\\n<head><ti…(+152 bytes)"; generalised forms differ: "- raw: 'Location: http://${v2}${req.path}/?x=1'" vs "- raw: 'Location: http://${v2}${req.path}/'" |  |
| class | `notfound@GET` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 64: http-core/get-root#0, http-core/get-root-minimal#0, http-core/get-root-curl#0, http-core/get-index-html#0, http-core/get-about#0, +59 |
| class | `range@GET` | 13 | false | http-core/range-many#0 answers differently from http-core/range-invalid#0: first differing byte 9: "206 Partial Content\\r\\nServer: nginx/1.28.…(+1945 bytes)" vs "416 Requested Range Not Satisfiable\\r\\nSer…(+347 bytes)"; generalised forms differ: "status: HTTP/1.1 206 Partial Content" vs "status: HTTP/1.1 416 Requested Range Not Satisfiable" |  |
| class | `range@GET path /robots.txt` | 11 | false | http-core/range-many#0 answers differently from http-core/range-invalid#0: first differing byte 9: "206 Partial Content\\r\\nServer: nginx/1.28.…(+1945 bytes)" vs "416 Requested Range Not Satisfiable\\r\\nSer…(+347 bytes)"; generalised forms differ: "status: HTTP/1.1 206 Partial Content" vs "status: HTTP/1.1 416 Requested Range Not Satisfiable" |  |
| class | `root@GET` | 4 | false | http-core/get-root-minimal#0 answers differently from http-core/get-root-query#0: first differing byte 69: "6 GMT\\r\\nContent-Type: text/html\\r\\nContent-…(+1510 bytes)" vs "9 GMT\\r\\nContent-Type: text/html\\r\\nContent-…(+1505 bytes)"; generalised forms differ: "- raw: 'Connection: keep-alive'" vs "- raw: 'Connection: close'" |  |
| class | `static` | 14 | false | http-core/get-favicon#0 answers differently from http-core/get-dir-index#0: first differing byte 90: "image/x-icon\\r\\nContent-Length: 1150\\r\\nLast…(+1257 bytes)" vs "text/html\\r\\nContent-Length: 956\\r\\nLast-Mod…(+1059 bytes)"; generalised forms differ: "- raw: 'Content-Type: image/x-icon'" vs "- raw: 'Content-Type: text/html'" |  |
| parametric | `/{p}` | 83 | false | http-core/host-ipv6-unbracketed#0 answers differently from http-core/host-port-mismatch#0: first differing byte 9: "400 Bad Request\\r\\nServer: nginx/1.28.3\\r\\nD…(+260 bytes)" vs "200 OK\\r\\nServer: nginx/1.28.3\\r\\nDate: Wed,…(+1565 bytes)"; generalised forms differ: "status: HTTP/1.1 400 Bad Request" vs "status: HTTP/1.1 200 OK" |  |
| parametric | `/{p}` | 4 | false | http-core/head-root#0 answers differently from http-core/head-404#0: first differing byte 9: "200 OK\\r\\nServer: nginx/1.28.3\\r\\nDate: Wed,…(+185 bytes)" vs "404 Not Found\\r\\nServer: nginx/1.28.3\\r\\nDat…(+101 bytes)"; generalised forms differ: "status: HTTP/1.1 200 OK" vs "status: HTTP/1.1 404 Not Found" |  |
| parametric | `/{p}` | 7 | false | http-core/post-static#0 and http-core/post-expect-100#0 differ in when they are answered (before or after the body) |  |

- flow (history): route http-core.pipeline-three.2 answers only in state after-http-core-pipeline-three-1
- flow (history): route http-core.keepalive-default-11.1 answers only in state start or after-http-core-keepalive-default-11-0
- flow (history): route http-core.keepalive-two.1 answers only in state after-http-core-keepalive-two-0
- flow (history): route http-core.pipeline-two.1 answers only in state after-http-core-pipeline-two-0
- flow (connection-policy): keep-alive idle timeout 65003 ms (shortest gap from the last response byte to the server's FIN in http-core/keepalive-timeout)

Required persona facts:
- `admin_email`: persona fact admin_email
- `canonical_host`: host name the reference names without reading it from the request
- `city`: persona fact city
- `content_mtime.epoch_hex`: persona fact content_mtime.epoch_hex
- `content_mtime.http_date`: persona fact content_mtime.http_date
- `content_mtime.nginx_autoindex`: persona fact content_mtime.nginx_autoindex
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
