# Compile

Profile `nginx-1.30.9`, 289 route(s), manifest 5758143243f7.

Probes: class 173, exact 321, parametric 3, skipped 19.

| proposal | family | members | accepted | reason | exceptions |
|---|---|---|---|---|---|
| class | `absolute-uri@GET.close` | 7 | false | http-core/absolute-uri-other-host#0 answers differently from http-core/absolute-uri-no-path#0: first differing byte 95: "plain\\r\\nContent-Length: 95\\r\\nLast-Modified…(+192 bytes)" vs "html\\r\\nContent-Length: 1380\\r\\nLast-Modifie…(+1479 bytes)"; generalised forms differ: "- raw: 'Content-Type: text/plain'" vs "- raw: 'Content-Type: text/html'" |  |
| class | `dir-redirect` | 3 | false | http-core/get-dir-no-slash-query#0 answers differently from http-core/get-dir-no-slash#0: first differing byte 189: "?x=1\\r\\nConnection: close\\r\\n\\r\\n<html>\\r\\n<head…(+156 bytes)" vs "\\r\\nConnection: close\\r\\n\\r\\n<html>\\r\\n<head><ti…(+152 bytes)"; generalised forms differ: "- raw: 'Location: http://${v2}${req.path}/?x=1'" vs "- raw: 'Location: http://${v2}${req.path}/'" |  |
| class | `notfound@GET` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 64: http-core/get-root#0, http-core/get-index-html#0, http-core/get-about#0, http-core/get-contact#0, http-core/get-robots#0, +59 |
| class | `range@GET` | 13 | false | http-core/range-many#0 answers differently from http-core/range-invalid#0: first differing byte 9: "200 OK\\r\\nServer: nginx/1.30.9\\r\\nDate: Tue,…(+278 bytes)" vs "416 Requested Range Not Satisfiable\\r\\nSer…(+347 bytes)"; generalised forms differ: "status: HTTP/1.1 200 OK" vs "status: HTTP/1.1 416 Requested Range Not Satisfiable" |  |
| class | `range@GET path /robots.txt` | 11 | false | http-core/range-many#0 answers differently from http-core/range-invalid#0: first differing byte 9: "200 OK\\r\\nServer: nginx/1.30.9\\r\\nDate: Tue,…(+278 bytes)" vs "416 Requested Range Not Satisfiable\\r\\nSer…(+347 bytes)"; generalised forms differ: "status: HTTP/1.1 200 OK" vs "status: HTTP/1.1 416 Requested Range Not Satisfiable" |  |
| class | `static` | 14 | false | http-core/get-favicon#0 answers differently from http-core/get-dir-index#0: first differing byte 90: "image/x-icon\\r\\nContent-Length: 1150\\r\\nLast…(+1257 bytes)" vs "text/html\\r\\nContent-Length: 956\\r\\nLast-Mod…(+1059 bytes)"; generalised forms differ: "- raw: 'Content-Type: image/x-icon'" vs "- raw: 'Content-Type: text/html'" |  |
| class | `bad-uri@GET@HTTP_1.0.plain` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 3: http-core/http10-host#0, http-forms/get-absent-10-hit#0, http-forms/get-absent-10-dir#0 |
| class | `bad-uri@GET@HTTP_1.0.close` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 2: http-forms/get-close-10-hit#0, http-forms/get-close-10-dir#0 |
| class | `bad-uri@GET@HTTP_1.0.keep-alive` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 2: http-forms/get-ka-10-hit#0, http-forms/get-ka-10-dir#0 |
| class | `bad-uri@GET.plain` | 4 | true | trained on 3 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 23: http-core/get-root-minimal#0, http-core/get-root-curl#0, http-forms/get-absent-index-html#0, http-forms/get-absent-about-html#0, http-forms/get-absent-contact-html#0, +18 |
| class | `bad-uri@GET.close` | 4 | true | trained on 3 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `bad-uri@GET.keep-alive` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 20: http-core/keepalive-timeout#0, http-forms/get-ka-index-html#0, http-forms/get-ka-about-html#0, http-forms/get-ka-contact-html#0, http-forms/get-ka-robots-txt#0, +15 |
| class | `dir-redirect@GET.plain` | 3 | false | held-out http-forms/get-absent-otherhost-dir is not predicted: m0/h/location/0 : bytes differ at byte 0 (expected Location: http://other.example.net/docs/\r\n, got Location: http://www.northwind-trading.example/docs/\r\n) |  |
| class | `notfound@GET@HTTP_1.0.plain-host-absent` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 2: http-core/http10-no-host#0, http-forms/get-absent-10-nohost-hit#0 |
| class | `notfound@GET@HTTP_1.0.plain` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `notfound@GET@HTTP_1.0.close` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `notfound@GET@HTTP_1.0.keep-alive-host-absent` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 1: http-forms/get-ka-10-nohost-hit#0 |
| class | `notfound@GET@HTTP_1.0.keep-alive` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `notfound@GET.plain-host-absent` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `notfound@GET.plain-host-empty` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `notfound@GET.plain` | 6 | true | trained on 4 member(s); 2 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `notfound@GET.plain-expect-100-continue` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 2: http-forms/get-absent-expect-continue-hit#0, http-forms/get-absent-expect-continue-dir#0 |
| class | `notfound@GET.plain-expect-x-unknown` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 2: http-forms/get-absent-expect-unknown-hit#0, http-forms/get-absent-expect-unknown-dir#0 |
| class | `notfound@GET.plain-host-address` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 3: http-forms/get-absent-iphost-hit#0, http-forms/get-absent-iphost-dir#0, http-forms/get-absent-iphost-err#0 |
| class | `notfound@GET.close-host-absent` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `notfound@GET.close-host-empty` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `notfound@GET.close` | 6 | true | trained on 4 member(s); 2 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `notfound@GET.close-expect-100-continue` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 2: http-forms/get-close-expect-continue-hit#0, http-forms/get-close-expect-continue-dir#0 |
| class | `notfound@GET.close-expect-x-unknown` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 2: http-forms/get-close-expect-unknown-hit#0, http-forms/get-close-expect-unknown-dir#0 |
| class | `notfound@GET.close-host-address` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 6: http-core/host-addr#0, http-core/host-addr-port#0, http-core/host-ipv6#0, http-forms/get-close-iphost-hit#0, http-forms/get-close-iphost-dir#0, +1 |
| class | `notfound@GET.keep-alive` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `notfound@HEAD@HTTP_1.0.plain-host-absent` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 1: http-forms/head-absent-10-nohost-hit#0 |
| class | `notfound@HEAD@HTTP_1.0.plain` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 3: http-forms/head-absent-10-hit#0, http-forms/head-absent-10-dir#0, http-forms/head-absent-10-err#0 |
| class | `notfound@HEAD@HTTP_1.0.close` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 3: http-forms/head-close-10-hit#0, http-forms/head-close-10-dir#0, http-forms/head-close-10-err#0 |
| class | `notfound@HEAD@HTTP_1.0.keep-alive-host-absent` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 1: http-forms/head-ka-10-nohost-hit#0 |
| class | `notfound@HEAD@HTTP_1.0.keep-alive` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 3: http-forms/head-ka-10-hit#0, http-forms/head-ka-10-dir#0, http-forms/head-ka-10-err#0 |
| class | `notfound@HEAD.plain-host-absent` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `notfound@HEAD.plain` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 20: http-forms/head-absent-index-html#0, http-forms/head-absent-about-html#0, http-forms/head-absent-contact-html#0, http-forms/head-absent-robots-txt#0, http-forms/head-absent-favicon-ico#0, +15 |
| class | `notfound@HEAD.plain-host-address` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 1: http-forms/head-absent-iphost-hit#0 |
| class | `notfound@HEAD.close` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 22: http-core/head-root#0, http-core/range-head#0, http-forms/head-close-index-html#0, http-forms/head-close-about-html#0, http-forms/head-close-contact-html#0, +17 |
| class | `notfound@HEAD.keep-alive` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 3: http-forms/head-ka-11-hit#0, http-forms/head-ka-11-dir#0, http-forms/head-ka-11-err#0 |
| class | `notfound@POST@HTTP_1.0.plain-body1` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 3: http-forms/post-absent-10-hit#0, http-forms/post-absent-10-dir#0, http-forms/post-absent-10-err#0 |
| class | `notfound@POST@HTTP_1.0.close-body1` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 3: http-forms/post-close-10-hit#0, http-forms/post-close-10-dir#0, http-forms/post-close-10-err#0 |
| class | `notfound@POST@HTTP_1.0.keep-alive-body1` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 3: http-forms/post-ka-10-hit#0, http-forms/post-ka-10-dir#0, http-forms/post-ka-10-err#0 |
| class | `notfound@POST.plain` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 1: http-forms/post-absent-nolength-hit#0 |
| class | `notfound@POST.plain-body0` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 1: http-forms/post-absent-cl0-hit#0 |
| class | `notfound@POST.plain-body1` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 3: http-forms/post-absent-11-hit#0, http-forms/post-absent-11-dir#0, http-forms/post-absent-11-err#0 |
| class | `notfound@POST.plain-body1048577` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `notfound@POST.plain-body1073741825` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `notfound@POST.plain-body-chunked` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 1: http-forms/post-absent-chunked-hit#0 |
| class | `notfound@POST.plain-expect-100-continue-body1` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 2: http-forms/post-absent-expect-continue-hit#0, http-forms/post-absent-expect-continue-dir#0 |
| class | `notfound@POST.plain-expect-x-unknown-body1` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 2: http-forms/post-absent-expect-unknown-hit#0, http-forms/post-absent-expect-unknown-dir#0 |
| class | `notfound@POST.close` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 2: http-core/post-no-length#0, http-forms/post-close-nolength-hit#0 |
| class | `notfound@POST.close-body0` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 2: http-core/post-empty#0, http-forms/post-close-cl0-hit#0 |
| class | `notfound@POST.close-body1` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 5: http-core/post-root#0, http-core/post-static#0, http-forms/post-close-11-hit#0, http-forms/post-close-11-dir#0, http-forms/post-close-11-err#0 |
| class | `notfound@POST.close-body1048577` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `notfound@POST.close-body1073741825` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `notfound@POST.close-body-chunked` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 2: http-core/post-chunked#0, http-forms/post-close-chunked-hit#0 |
| class | `notfound@POST.close-expect-100-continue-body1` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 3: http-core/post-expect-100#0, http-forms/post-close-expect-continue-hit#0, http-forms/post-close-expect-continue-dir#0 |
| class | `notfound@POST.close-expect-x-unknown-body1` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 2: http-forms/post-close-expect-unknown-hit#0, http-forms/post-close-expect-unknown-dir#0 |
| class | `notfound@POST.keep-alive-body1` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 3: http-forms/post-ka-11-hit#0, http-forms/post-ka-11-dir#0, http-forms/post-ka-11-err#0 |
| class | `static@GET.plain` | 16 | false | http-forms/get-absent-downloads-terms-txt#0 answers differently from http-forms/get-absent-assets-js-site-js#0: first differing byte 68: "45 GMT\\r\\nContent-Type: text/plain\\r\\nConten…(+200 bytes)" vs "39 GMT\\r\\nContent-Type: application/javasc…(+262 bytes)"; generalised forms differ: "- raw: 'Content-Type: text/plain'" vs "- raw: 'Content-Type: application/javascript'" |  |
| class | `static@GET.keep-alive` | 16 | false | http-forms/get-ka-sitemap-xml#0 answers differently from http-forms/get-ka-downloads-slash#0: first differing byte 68: "34 GMT\\r\\nContent-Type: text/xml\\r\\nContent-…(+510 bytes)" vs "52 GMT\\r\\nContent-Type: text/html\\r\\nTransfe…(+565 bytes)"; generalised forms differ: "- raw: 'Content-Type: text/xml'" vs "- raw: 'Content-Type: text/html'" |  |
| class | `static@HEAD.plain` | 16 | false | http-forms/head-absent-contact-html#0 answers differently from http-forms/head-absent-downloads-archive-slash#0: first differing byte 68: "29 GMT\\r\\nContent-Type: text/html\\r\\nContent…(+131 bytes)" vs "55 GMT\\r\\nContent-Type: text/html\\r\\nConnect…(+19 bytes)"; generalised forms differ: "- raw: 'Content-Length: 1101'" vs "- raw: 'Connection: keep-alive'" |  |
| class | `static@HEAD.close` | 16 | false | http-forms/head-close-downloads-price-list-2026-csv#0 answers differently from http-forms/head-close-assets-js-site-js#0: first differing byte 69: "5 GMT\\r\\nContent-Type: application/octet-s…(+138 bytes)" vs "1 GMT\\r\\nContent-Type: application/javascr…(+136 bytes)"; generalised forms differ: "- raw: 'Content-Type: application/octet-stream'" vs "- raw: 'Content-Type: application/javascript'" |  |
| parametric | `/{p}` | 62 | false | http-core/range-invalid#0 answers differently from http-core/host-port-mismatch#0: first differing byte 9: "416 Requested Range Not Satisfiable\\r\\nSer…(+347 bytes)" vs "200 OK\\r\\nServer: nginx/1.30.9\\r\\nDate: Tue,…(+1565 bytes)"; generalised forms differ: "status: HTTP/1.1 416 Requested Range Not Satisfiable" vs "status: HTTP/1.1 200 OK" |  |
| parametric | `/{p}` | 3 | false | http-core/head-root#0 answers differently from http-core/head-404#0: first differing byte 9: "200 OK\\r\\nServer: nginx/1.30.9\\r\\nDate: Tue,…(+185 bytes)" vs "404 Not Found\\r\\nServer: nginx/1.30.9\\r\\nDat…(+101 bytes)"; generalised forms differ: "status: HTTP/1.1 200 OK" vs "status: HTTP/1.1 404 Not Found" |  |
| parametric | `/{p}` | 3 | false | http-core/post-404#0 answers differently from http-core/post-static#0: first differing byte 11: "4 Not Found\\r\\nServer: nginx/1.30.9\\r\\nDate:…(+252 bytes)" vs "5 Not Allowed\\r\\nServer: nginx/1.30.9\\r\\nDat…(+258 bytes)"; generalised forms differ: "status: HTTP/1.1 404 Not Found" vs "status: HTTP/1.1 405 Not Allowed" |  |
| parametric | `/{p}` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| parametric | `/{p}` | 3 | false | http-forms/get-absent-iphost-dir#0 answers differently from http-forms/get-absent-iphost-hit#0: first differing byte 9: "301 Moved Permanently\\r\\nServer: nginx/1.3…(+318 bytes)" vs "200 OK\\r\\nServer: nginx/1.30.9\\r\\nDate: Tue,…(+1570 bytes)"; generalised forms differ: "status: HTTP/1.1 301 Moved Permanently" vs "status: HTTP/1.1 200 OK" |  |
| parametric | `/{p}` | 3 | false | trial bundle refused: the runtime refuses the compiled bundle:
profile bundle refused (1 error(s))
  error: routes/compiled.yaml: routes[289].id: duplicate route id `param.http-forms._-p-` |  |
| parametric | `/{p}` | 11 | false | http-forms/get-absent-otherhost-hit#0 answers differently from http-forms/get-absent-contact-html#0: first differing byte 66: "2:08 GMT\\r\\nContent-Type: text/html\\r\\nConte…(+1513 bytes)" vs "1:28 GMT\\r\\nContent-Type: text/html\\r\\nConte…(+1234 bytes)"; generalised forms differ: "- raw: 'ETag: \"${v3}-564\"'" vs "- raw: 'ETag: \"${v3}-44d\"'" |  |
| parametric | `/{p}` | 3 | false | trial bundle refused: the runtime refuses the compiled bundle:
profile bundle refused (1 error(s))
  error: routes/compiled.yaml: routes[289].id: duplicate route id `param.http-forms._-p-` |  |
| parametric | `/{p}` | 3 | false | http-forms/get-close-iphost-hit#0 answers differently from http-forms/get-close-iphost-err#0: first differing byte 9: "200 OK\\r\\nServer: nginx/1.30.9\\r\\nDate: Tue,…(+1565 bytes)" vs "400 Bad Request\\r\\nServer: nginx/1.30.9\\r\\nD…(+260 bytes)"; generalised forms differ: "status: HTTP/1.1 200 OK" vs "status: HTTP/1.1 400 Bad Request" |  |
| parametric | `/{p}` | 3 | false | trial bundle refused: the runtime refuses the compiled bundle:
profile bundle refused (1 error(s))
  error: routes/compiled.yaml: routes[289].id: duplicate route id `param.http-forms._-p-` |  |
| parametric | `/{p}` | 4 | false | http-forms/get-close-11-dir#0 answers differently from http-forms/get-close-11-hit#0: first differing byte 9: "301 Moved Permanently\\r\\nServer: nginx/1.3…(+332 bytes)" vs "200 OK\\r\\nServer: nginx/1.30.9\\r\\nDate: Tue,…(+1565 bytes)"; generalised forms differ: "status: HTTP/1.1 301 Moved Permanently" vs "status: HTTP/1.1 200 OK" |  |
| parametric | `/{p}` | 9 | false | http-forms/get-ka-about-html#0 answers differently from http-forms/get-ka-sitemap-xml#0: first differing byte 68: "27 GMT\\r\\nContent-Type: text/html\\r\\nContent…(+1110 bytes)" vs "34 GMT\\r\\nContent-Type: text/xml\\r\\nContent-…(+510 bytes)"; generalised forms differ: "- raw: 'Content-Type: text/html'" vs "- raw: 'Content-Type: text/xml'" |  |
| parametric | `/{p}` | 3 | false | http-forms/head-absent-10-dir#0 answers differently from http-forms/head-absent-10-err#0: first differing byte 9: "301 Moved Permanently\\r\\nServer: nginx/1.3…(+163 bytes)" vs "400 Bad Request\\r\\nServer: nginx/1.30.9\\r\\nD…(+103 bytes)"; generalised forms differ: "status: HTTP/1.1 301 Moved Permanently" vs "status: HTTP/1.1 400 Bad Request" |  |
| parametric | `/{p}` | 3 | false | http-forms/head-close-10-dir#0 answers differently from http-forms/head-close-10-err#0: first differing byte 9: "301 Moved Permanently\\r\\nServer: nginx/1.3…(+163 bytes)" vs "400 Bad Request\\r\\nServer: nginx/1.30.9\\r\\nD…(+103 bytes)"; generalised forms differ: "status: HTTP/1.1 301 Moved Permanently" vs "status: HTTP/1.1 400 Bad Request" |  |
| parametric | `/{p}` | 3 | false | http-forms/head-ka-10-err#0 answers differently from http-forms/head-ka-10-hit#0: first differing byte 9: "400 Bad Request\\r\\nServer: nginx/1.30.9\\r\\nD…(+103 bytes)" vs "200 OK\\r\\nServer: nginx/1.30.9\\r\\nDate: Tue,…(+190 bytes)"; generalised forms differ: "status: HTTP/1.1 400 Bad Request" vs "status: HTTP/1.1 200 OK" |  |
| parametric | `/{p}` | 10 | false | http-forms/head-absent-downloads#0 answers differently from http-forms/head-absent-contact-html#0: first differing byte 9: "301 Moved Permanently\\r\\nServer: nginx/1.3…(+173 bytes)" vs "200 OK\\r\\nServer: nginx/1.30.9\\r\\nDate: Tue,…(+190 bytes)"; generalised forms differ: "status: HTTP/1.1 301 Moved Permanently" vs "status: HTTP/1.1 200 OK" |  |
| parametric | `/{p}` | 10 | false | http-forms/head-close-contact-html#0 answers differently from http-forms/head-close-11-dir#0: first differing byte 9: "200 OK\\r\\nServer: nginx/1.30.9\\r\\nDate: Tue,…(+185 bytes)" vs "301 Moved Permanently\\r\\nServer: nginx/1.3…(+163 bytes)"; generalised forms differ: "status: HTTP/1.1 200 OK" vs "status: HTTP/1.1 301 Moved Permanently" |  |
| parametric | `/{p}` | 3 | false | http-forms/head-ka-11-hit#0 answers differently from http-forms/head-ka-11-err#0: first differing byte 9: "200 OK\\r\\nServer: nginx/1.30.9\\r\\nDate: Tue,…(+190 bytes)" vs "400 Bad Request\\r\\nServer: nginx/1.30.9\\r\\nD…(+103 bytes)"; generalised forms differ: "status: HTTP/1.1 200 OK" vs "status: HTTP/1.1 400 Bad Request" |  |
| parametric | `/{p}` | 3 | false | http-forms/post-absent-10-hit#0 answers differently from http-forms/post-absent-10-err#0: first differing byte 11: "5 Not Allowed\\r\\nServer: nginx/1.30.9\\r\\nDat…(+258 bytes)" vs "0 Bad Request\\r\\nServer: nginx/1.30.9\\r\\nDat…(+258 bytes)"; generalised forms differ: "status: HTTP/1.1 405 Not Allowed" vs "status: HTTP/1.1 400 Bad Request" |  |
| parametric | `/{p}` | 3 | false | http-forms/post-close-10-err#0 answers differently from http-forms/post-close-10-hit#0: first differing byte 11: "0 Bad Request\\r\\nServer: nginx/1.30.9\\r\\nDat…(+258 bytes)" vs "5 Not Allowed\\r\\nServer: nginx/1.30.9\\r\\nDat…(+258 bytes)"; generalised forms differ: "status: HTTP/1.1 400 Bad Request" vs "status: HTTP/1.1 405 Not Allowed" |  |
| parametric | `/{p}` | 3 | false | http-forms/post-ka-10-hit#0 answers differently from http-forms/post-ka-10-err#0: first differing byte 11: "5 Not Allowed\\r\\nServer: nginx/1.30.9\\r\\nDat…(+263 bytes)" vs "0 Bad Request\\r\\nServer: nginx/1.30.9\\r\\nDat…(+258 bytes)"; generalised forms differ: "status: HTTP/1.1 405 Not Allowed" vs "status: HTTP/1.1 400 Bad Request" |  |
| parametric | `/{p}` | 3 | false | http-forms/post-absent-11-err#0 answers differently from http-forms/post-absent-11-dir#0: first differing byte 9: "400 Bad Request\\r\\nServer: nginx/1.30.9\\r\\nD…(+260 bytes)" vs "301 Moved Permanently\\r\\nServer: nginx/1.3…(+337 bytes)"; generalised forms differ: "status: HTTP/1.1 400 Bad Request" vs "status: HTTP/1.1 301 Moved Permanently" |  |
| parametric | `/{p}` | 3 | false | http-forms/post-close-11-hit#0 answers differently from http-forms/post-close-11-err#0: first differing byte 11: "5 Not Allowed\\r\\nServer: nginx/1.30.9\\r\\nDat…(+258 bytes)" vs "0 Bad Request\\r\\nServer: nginx/1.30.9\\r\\nDat…(+258 bytes)"; generalised forms differ: "status: HTTP/1.1 405 Not Allowed" vs "status: HTTP/1.1 400 Bad Request" |  |
| parametric | `/{p}` | 3 | false | http-forms/post-ka-11-err#0 answers differently from http-forms/post-ka-11-dir#0: first differing byte 9: "400 Bad Request\\r\\nServer: nginx/1.30.9\\r\\nD…(+260 bytes)" vs "301 Moved Permanently\\r\\nServer: nginx/1.3…(+337 bytes)"; generalised forms differ: "status: HTTP/1.1 400 Bad Request" vs "status: HTTP/1.1 301 Moved Permanently" |  |

Exceptions excluded from their rule (the rule refuses these request shapes):

- `bad-uri@GET@HTTP_1.0.close`: path one of "/", "/docs" (covers 2: http-forms/get-close-10-hit#0, http-forms/get-close-10-dir#0)
- `bad-uri@GET@HTTP_1.0.keep-alive`: path one of "/", "/docs" (covers 2: http-forms/get-ka-10-hit#0, http-forms/get-ka-10-dir#0)
- `notfound@GET@HTTP_1.0.plain-host-absent`: path one of "/" (covers 2: http-core/http10-no-host#0, http-forms/get-absent-10-nohost-hit#0)
- `notfound@GET@HTTP_1.0.keep-alive-host-absent`: path one of "/" (covers 1: http-forms/get-ka-10-nohost-hit#0)
- `notfound@GET.plain-expect-100-continue`: path one of "/", "/docs" (covers 2: http-forms/get-absent-expect-continue-hit#0, http-forms/get-absent-expect-continue-dir#0)
- `notfound@GET.plain-expect-x-unknown`: path one of "/", "/docs" (covers 2: http-forms/get-absent-expect-unknown-hit#0, http-forms/get-absent-expect-unknown-dir#0)
- `notfound@GET.close-expect-100-continue`: path one of "/", "/docs" (covers 2: http-forms/get-close-expect-continue-hit#0, http-forms/get-close-expect-continue-dir#0)
- `notfound@GET.close-expect-x-unknown`: path one of "/", "/docs" (covers 2: http-forms/get-close-expect-unknown-hit#0, http-forms/get-close-expect-unknown-dir#0)
- `notfound@HEAD@HTTP_1.0.plain-host-absent`: path one of "/" (covers 1: http-forms/head-absent-10-nohost-hit#0)
- `notfound@HEAD@HTTP_1.0.keep-alive-host-absent`: path one of "/" (covers 1: http-forms/head-ka-10-nohost-hit#0)
- `notfound@HEAD.plain-host-address`: path one of "/" (covers 1: http-forms/head-absent-iphost-hit#0)
- `notfound@POST.plain`: path one of "/" (covers 1: http-forms/post-absent-nolength-hit#0)
- `notfound@POST.plain-body0`: path one of "/" (covers 1: http-forms/post-absent-cl0-hit#0)
- `notfound@POST.plain-body-chunked`: path one of "/" (covers 1: http-forms/post-absent-chunked-hit#0)
- `notfound@POST.plain-expect-100-continue-body1`: path one of "/", "/docs" (covers 2: http-forms/post-absent-expect-continue-hit#0, http-forms/post-absent-expect-continue-dir#0)
- `notfound@POST.plain-expect-x-unknown-body1`: path one of "/", "/docs" (covers 2: http-forms/post-absent-expect-unknown-hit#0, http-forms/post-absent-expect-unknown-dir#0)
- `notfound@POST.close`: path one of "/" (covers 2: http-core/post-no-length#0, http-forms/post-close-nolength-hit#0)
- `notfound@POST.close-body0`: path one of "/" (covers 2: http-core/post-empty#0, http-forms/post-close-cl0-hit#0)
- `notfound@POST.close-body-chunked`: path one of "/" (covers 2: http-core/post-chunked#0, http-forms/post-close-chunked-hit#0)
- `notfound@POST.close-expect-x-unknown-body1`: path one of "/", "/docs" (covers 2: http-forms/post-close-expect-unknown-hit#0, http-forms/post-close-expect-unknown-dir#0)

- flow (history): route http-core.keepalive-two.1 answers only in state after-http-core-keepalive-two-0
- flow (history): route http-core.pipeline-two.1 answers only in state after-http-core-pipeline-two-0
- flow (connection-policy-unknown): limits.max_request_line: no refusal observed (largest accepted 77 bytes); engine default 16384
- flow (connection-policy-unknown): limits.max_header_line: no refusal observed (largest accepted 270 bytes); engine default 16384
- flow (connection-policy-unknown): limits.max_head: no refusal observed (largest accepted 438 bytes); engine default 65536
- flow (connection-policy-unknown): limits.max_headers: no refusal observed (largest accepted 11 header lines); engine default 200
- flow (connection-policy-unknown): non_http.request_line_rules: no request answered before its head ended
- flow (connection-policy-unknown): parse.version: no non-canonical version token captured
- flow (connection-policy-unknown): timeouts.initial_idle: no connection without a request was closed by the reference
- flow (connection-policy-unknown): timeouts.header: no incomplete head was closed by the reference
- flow (connection-policy): linger: when unread, FIN first, then read and discard for at most 1 ms: the reference sent FIN within 1 ms of its answer while client bytes were unread (http-core/h2-prior-knowledge); how long it would keep reading a client that goes on sending is not observable through the lab gateway
- flow (connection-policy-unknown): max_requests: not reached (at most 120 answers on one connection)
- flow (connection-policy-unknown): half_close: no request followed by a client half close was captured
- flow (connection-policy-unknown): eof.incomplete_head: no incomplete head followed by a client half close was captured
- flow (connection-policy): keep-alive idle timeout 65035 ms (shortest gap from the last response byte to the server's FIN in http-core/keepalive-timeout)
- flow (interim): 100 Continue is sent by 2 routes and not by the others: the reference does not send it to every request that asks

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
- warning: latency class host-addr merged into root: the same answer, and no request feature tells http-core/host-addr#0 from http-core/get-root#0
- warning: latency class host-duplicate-same merged into host-duplicate: the same answer, and no request feature tells http-core/host-duplicate-same#0 from http-core/host-duplicate#0
- warning: latency class host-empty merged into root: the same answer, and no request feature tells http-core/host-empty#0 from http-forms/get-absent-nohost-hit#0
- warning: latency class host-long merged into host-random: the same answer, and no request feature tells http-core/host-long#0 from http-core/host-random#0
- warning: latency class version merged into root: the same answer, and no request feature tells http-core/http11-no-host#0 from http-forms/get-absent-nohost-hit#0
- warning: latency class keepalive-default-11 merged into pipeline-three: the same answer, and no request feature tells http-core/keepalive-default-11#1 from http-core/pipeline-three#2
- warning: latency class pipeline-three merged into root: the same answer, and no request feature tells http-core/pipeline-three#2 from http-core/get-root#0
- warning: latency class version merged into root: the same answer, and no request feature tells http-core/http10-no-host#0 from http-core/get-root#0
- warning: latency class static merged into pipeline-head-get: the same answer, and no request feature tells http-core/get-robots#0 from http-core/pipeline-head-get#1
- warning: latency class keepalive-default-11 merged into static: the same answer, and no request feature tells http-core/keepalive-default-11#0 from http-forms/get-absent-robots-txt#0
- warning: latency class timeout merged into keepalive-two: the same answer, and no request feature tells http-core/keepalive-timeout#0 from http-core/keepalive-two#0
- warning: latency class keepalive-two merged into static: the same answer, and no request feature tells http-core/keepalive-two#0 from http-forms/get-absent-robots-txt#0
- warning: latency class pipeline-three merged into pipeline-two: the same answer, and no request feature tells http-core/pipeline-three#0 from http-core/pipeline-two#0
- warning: latency class post-empty merged into root: the same answer, and no request feature tells http-core/post-empty#0 from http-forms/post-close-cl0-hit#0
- warning: latency class post-no-length merged into root: the same answer, and no request feature tells http-core/post-no-length#0 from http-forms/post-close-cl0-hit#0
- warning: latency class post-root merged into root: the same answer, and no request feature tells http-core/post-root#0 from http-forms/post-close-cl0-hit#0
- warning: head-as-get: not set: http-forms/head-absent-downloads-slash and http-forms/get-absent-downloads-slash are answered differently (header names or order)
