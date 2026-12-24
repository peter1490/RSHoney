# Compile

Profile `tomcat-11.0.30`, 1692 route(s), manifest b5c399792a5b.

Probes: class 134, exact 1148, failed 4, parametric 62, policy 4, skipped 5.

| proposal | family | members | accepted | reason | exceptions |
|---|---|---|---|---|---|
| class | `manager-html@GET.close` | 19 | true | trained on 13 member(s); 6 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `login-form@POST.close-body1` | 12 | true | trained on 8 member(s); 4 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `manager-html@GET.plain` | 11 | true | trained on 7 member(s); 4 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `manager-html@GET.keep-alive` | 9 | true | trained on 6 member(s); 3 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `root@GET.close` | 8 | true | trained on 5 member(s); 3 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `tls-manager-html@GET.close` | 7 | true | trained on 5 member(s); 2 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `notfound@GET.plain` | 6 | false | tomcat/rand-get-absent-slash#0 answers differently from tomcat/rand-get-absent-jsp#0: first differing byte 93: "65\\r\\nDate: Thu, 24 Dec 2026 06:32:58 GMT\\r…(+768 bytes)" vs "43\\r\\nDate: Thu, 24 Dec 2026 06:32:55 GMT\\r…(+746 bytes)"; generalised forms differ: "blob: 8561124893b1cd7572ad7598a8498fc0492efc226a7c70d7a98981f134c4f826" vs "blob: 007e6bef0fe0f200846c5bd47a3ed7d5c70d8862965f06ee75ce7d6370465889" |  |
| class | `notfound@GET.close` | 6 | false | tomcat/rand-get-close-jsp#0 answers differently from tomcat/rand-get-close-portal#0: first differing byte 93: "43\\r\\nDate: Thu, 24 Dec 2026 06:32:56 GMT\\r…(+765 bytes)" vs "71\\r\\nDate: Thu, 24 Dec 2026 06:32:59 GMT\\r…(+793 bytes)"; generalised forms differ: "blob: 007e6bef0fe0f200846c5bd47a3ed7d5c70d8862965f06ee75ce7d6370465889" vs "blob: 06e5cdb6284c5a423a2bf772774c8d865f35571b3e1c329daff0c9fba6551602" |  |
| class | `notfound@GET.keep-alive` | 6 | false | tomcat/rand-get-ka-slash#0 answers differently from tomcat/rand-get-ka-html#0: first differing byte 127: "8 GMT\\r\\nKeep-Alive: timeout=20\\r\\nConnectio…(+782 bytes)" vs "5 GMT\\r\\nKeep-Alive: timeout=20\\r\\nConnectio…(+782 bytes)"; generalised forms differ: "blob: 8561124893b1cd7572ad7598a8498fc0492efc226a7c70d7a98981f134c4f826" vs "blob: adc3abd85930df3ab2475e640e2d3eeeab927cbaa0b63b66b36f31f0af313b33" |  |
| class | `notfound@HEAD` | 6 | false | tomcat/rand-head-close-html#0 answers differently from tomcat/rand-head-close-plain#0: first differing byte 94: "5\\r\\nDate: Thu, 24 Dec 2026 06:32:55 GMT\\r\\n…(+21 bytes)" vs "0\\r\\nDate: Thu, 24 Dec 2026 06:32:54 GMT\\r\\n…(+21 bytes)"; generalised forms differ: "- raw: 'Content-Length: 765'" vs "- raw: 'Content-Length: 760'" |  |
| class | `tls-manager-html@GET.keep-alive` | 6 | true | trained on 4 member(s); 2 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `forbidden@GET.close` | 5 | true | trained on 3 member(s); 2 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `icon@GET.close` | 5 | true | trained on 3 member(s); 2 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 6: tomcat/range-first-favicon#0, tomcat/range-suffix-favicon#0, tomcat/range-open-favicon#0, tomcat/range-multi-favicon#0, tomcat/range-beyond-favicon#0, +1 |
| class | `login-form@POST.plain-body1` | 5 | true | trained on 3 member(s); 2 held-out member(s) predicted through the runtime and every member reproduced (differ passed) | 1: tomcat/partial-body#0 |
| class | `login-form@POST.keep-alive-body1` | 5 | true | trained on 3 member(s); 2 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `portal-home@GET.close` | 5 | true | trained on 3 member(s); 2 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `tls-login-form@POST.close-body1` | 5 | true | trained on 3 member(s); 2 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `forbidden@GET.plain` | 4 | true | trained on 3 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `icon@GET.plain` | 4 | true | trained on 3 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `portal-home@GET.plain` | 4 | true | trained on 3 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `root@GET.plain` | 4 | true | trained on 3 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `tls-manager-html@GET.plain` | 4 | true | trained on 3 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `api@GET.plain` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `api@GET.close` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `tls-login-form@POST.plain-body1` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| class | `tls-login-form@POST.keep-alive-body1` | 3 | true | trained on 2 member(s); 1 held-out member(s) predicted through the runtime and every member reproduced (differ passed) |  |
| parametric | `/{p}` | 4 | false | tomcat/delete-close-root#0 answers differently from tomcat/delete-close-release-notes-txt#0: first differing byte 22: "GET, HEAD, POST, OPTIONS\\r\\nContent-Type: …(+897 bytes)" vs "OPTIONS, GET, HEAD, POST\\r\\nContent-Type: …(+812 bytes)"; generalised forms differ: "- raw: 'Allow: GET, HEAD, POST, OPTIONS'" vs "- raw: 'Allow: OPTIONS, GET, HEAD, POST'" |  |
| parametric | `/{p}` | 7 | false | tomcat/get-absent-10-nohost-index-jsp#0 answers differently from tomcat/get-absent-10-nohost-tomcat-css#0: first differing byte 15: "Content-Type: text/html;charset=UTF-8\\r\\nD…(+11274 bytes)" vs "Accept-Ranges: bytes\\r\\nETag: W/\"5584-1796…(+5746 bytes)"; generalised forms differ: "- raw: 'Content-Type: text/html;charset=UTF-8'" vs "- raw: 'Accept-Ranges: bytes'" |  |
| parametric | `/{p}` | 17 | false | tomcat/get-absent-10-root#0 answers differently from tomcat/get-absent-10-asf-logo-wide-svg#0: first differing byte 15: "Content-Type: text/html;charset=UTF-8\\r\\nD…(+11274 bytes)" vs "Accept-Ranges: bytes\\r\\nETag: W/\"7089-1796…(+7256 bytes)"; generalised forms differ: "- raw: 'Content-Type: text/html;charset=UTF-8'" vs "- raw: 'Accept-Ranges: bytes'" |  |
| parametric | `/{p}` | 6 | false | tomcat/get-ka-10-nohost-index-jsp#0 answers differently from tomcat/get-ka-10-nohost-release-notes-txt#0: first differing byte 15: "Content-Type: text/html;charset=UTF-8\\r\\nD…(+11274 bytes)" vs "Accept-Ranges: bytes\\r\\nETag: W/\"6470-1796…(+6663 bytes)"; generalised forms differ: "- raw: 'Content-Type: text/html;charset=UTF-8'" vs "- raw: 'Accept-Ranges: bytes'" |  |
| parametric | `/{p}` | 16 | false | tomcat/get-ka-10-root#0 answers differently from tomcat/get-ka-10-favicon-ico#0: first differing byte 15: "Content-Type: text/html;charset=UTF-8\\r\\nD…(+11274 bytes)" vs "Accept-Ranges: bytes\\r\\nETag: W/\"21630-179…(+21827 bytes)"; generalised forms differ: "- raw: 'Content-Type: text/html;charset=UTF-8'" vs "- raw: 'Accept-Ranges: bytes'" |  |
| parametric | `/{p}` | 6 | false | tomcat/get-absent-iphost-tomcat-css#0 answers differently from tomcat/get-absent-iphost-favicon-ico#0: first differing byte 46: "5584-1796256478000\"\\r\\nLast-Modified: Thu,…(+5696 bytes)" vs "21630-1796256478000\"\\r\\nLast-Modified: Thu…(+21748 bytes)"; generalised forms differ: "- raw: 'ETag: W/\"5584-1796256478000\"'" vs "- raw: 'ETag: W/\"21630-1796256478000\"'" |  |
| parametric | `/{p}` | 71 | false | tomcat/get-absent-tomcat-svg#0 answers differently from tomcat/tls-scan-get-absent-robots-txt#0: first differing byte 9: "200 \\r\\nAccept-Ranges: bytes\\r\\nETag: W/\"677…(+67951 bytes)" vs "404 \\r\\nContent-Type: text/html;charset=ut…(+849 bytes)"; generalised forms differ: "status: 'HTTP/1.1 200 '" vs "status: 'HTTP/1.1 404 '" |  |
| parametric | `/{p}` | 7 | false | held-out tomcat/get-close-nohost-root is not predicted: : expected a HTTP response (expected -, got (no bytes)) |  |
| parametric | `/{p}` | 8 | false | tomcat/tls-get-close-iphost-favicon-ico#0 answers differently from tomcat/get-close-iphost-robots-txt#0: first differing byte 9: "200 \\r\\nAccept-Ranges: bytes\\r\\nETag: W/\"216…(+21804 bytes)" vs "404 \\r\\nContent-Type: text/html;charset=ut…(+868 bytes)"; generalised forms differ: "status: 'HTTP/1.1 200 '" vs "status: 'HTTP/1.1 404 '" |  |
| parametric | `/{p}` | 115 | false | tomcat/uri-nul#0 answers differently from tomcat/scan-get-close-xmlrpc-php#0: first differing byte 11: "0 \\r\\nContent-Type: text/html;charset=utf-…(+900 bytes)" vs "4 \\r\\nContent-Type: text/html;charset=utf-…(+866 bytes)"; generalised forms differ: "status: 'HTTP/1.1 400 '" vs "status: 'HTTP/1.1 404 '" |  |
| parametric | `/{p}` | 47 | false | tomcat/tls-scan-get-ka-wp-login-php#0 answers differently from tomcat/tls-scan-get-ka-shell-jsp#0: first differing byte 93: "64\\r\\nDate: Thu, 24 Dec 2026 06:29:09 GMT\\r…(+815 bytes)" vs "40\\r\\nDate: Thu, 24 Dec 2026 06:29:20 GMT\\r…(+791 bytes)"; generalised forms differ: "blob: b2ac88b0f4b877cb0c3408cffa438aa98e9df9766fcfd741a08455526a28dee2" vs "blob: c139c55fb1c14423c17786b669dcbe9c3b813bc14331e0fcbcf4b8ee67161d6b" |  |
| parametric | `/{p}` | 16 | false | tomcat/head-absent-host-manager#0 answers differently from tomcat/head-absent-release-notes-txt#0: first differing byte 9: "302 \\r\\nLocation: /host-manager/\\r\\nDate: Th…(+31 bytes)" vs "200 \\r\\nAccept-Ranges: bytes\\r\\nETag: W/\"647…(+151 bytes)"; generalised forms differ: "status: 'HTTP/1.1 302 '" vs "status: 'HTTP/1.1 200 '" |  |
| parametric | `/{p}` | 41 | false | tomcat/tls-head-close-manager#0 answers differently from tomcat/scan-head-close-sitemap-xml#0: first differing byte 9: "302 \\r\\nLocation: /manager/\\r\\nDate: Thu, 24…(+45 bytes)" vs "404 \\r\\nContent-Type: text/html;charset=ut…(+106 bytes)"; generalised forms differ: "status: 'HTTP/1.1 302 '" vs "status: 'HTTP/1.1 404 '" |  |
| parametric | `/{p}` | 3 | false | tomcat/options-absent-root#0 answers differently from tomcat/options-absent-release-notes-txt#0: first differing byte 22: "GET, HEAD, POST, OPTIONS\\r\\nContent-Length…(+44 bytes)" vs "OPTIONS, GET, HEAD, POST\\r\\nContent-Length…(+44 bytes)"; generalised forms differ: "- raw: 'Allow: GET, HEAD, POST, OPTIONS'" vs "- raw: 'Allow: OPTIONS, GET, HEAD, POST'" |  |
| parametric | `/{p}` | 5 | false | held-out tomcat/tls-options-close-root is not predicted: : expected a HTTP response (expected -, got (no bytes)) |  |
| parametric | `/{p}` | 3 | false | tomcat/options-ka-release-notes-txt#0 answers differently from tomcat/options-ka-root#0: first differing byte 22: "OPTIONS, GET, HEAD, POST\\r\\nContent-Length…(+92 bytes)" vs "GET, HEAD, POST, OPTIONS\\r\\nContent-Length…(+92 bytes)"; generalised forms differ: "- raw: 'Allow: OPTIONS, GET, HEAD, POST'" vs "- raw: 'Allow: GET, HEAD, POST, OPTIONS'" |  |
| parametric | `/{p}` | 3 | false | tomcat/patch-close-release-notes-txt#0 answers differently from tomcat/patch-close-root#0: first differing byte 22: "OPTIONS, GET, HEAD, POST\\r\\nContent-Type: …(+880 bytes)" vs "GET, HEAD, POST, OPTIONS\\r\\nContent-Type: …(+897 bytes)"; generalised forms differ: "- raw: 'Allow: OPTIONS, GET, HEAD, POST'" vs "- raw: 'Allow: GET, HEAD, POST, OPTIONS'" |  |
| parametric | `/{p}` | 3 | false | tomcat/post-absent-root#0 answers differently from tomcat/post-absent-favicon-ico#0: first differing byte 15: "Content-Type: text/html;charset=UTF-8\\r\\nT…(+11303 bytes)" vs "Accept-Ranges: bytes\\r\\nETag: W/\"21630-179…(+21779 bytes)"; generalised forms differ: "- raw: 'Content-Type: text/html;charset=UTF-8'" vs "- raw: 'Accept-Ranges: bytes'" |  |
| parametric | `/{p}` | 5 | false | tomcat/post-close-root#0 answers differently from tomcat/tls-post-close-favicon-ico#0: first differing byte 15: "Content-Type: text/html;charset=UTF-8\\r\\nT…(+11322 bytes)" vs "Accept-Ranges: bytes\\r\\nETag: W/\"21630-179…(+21798 bytes)"; generalised forms differ: "- raw: 'Content-Type: text/html;charset=UTF-8'" vs "- raw: 'Accept-Ranges: bytes'" |  |
| parametric | `/{p}` | 3 | false | tomcat/post-ka-root#0 answers differently from tomcat/post-ka-favicon-ico#0: first differing byte 15: "Content-Type: text/html;charset=UTF-8\\r\\nT…(+11351 bytes)" vs "Accept-Ranges: bytes\\r\\nETag: W/\"21630-179…(+21827 bytes)"; generalised forms differ: "- raw: 'Content-Type: text/html;charset=UTF-8'" vs "- raw: 'Accept-Ranges: bytes'" |  |
| parametric | `/{p}` | 4 | false | tomcat/put-close-release-notes-txt#0 answers differently from tomcat/put-close-root#0: first differing byte 22: "OPTIONS, GET, HEAD, POST\\r\\nContent-Type: …(+812 bytes)" vs "GET, HEAD, POST, OPTIONS\\r\\nContent-Type: …(+897 bytes)"; generalised forms differ: "- raw: 'Allow: OPTIONS, GET, HEAD, POST'" vs "- raw: 'Allow: GET, HEAD, POST, OPTIONS'" |  |
| parametric | `/{p}` | 3 | false | held-out tomcat/trace-close-root is not predicted: : expected a HTTP response (expected -, got (no bytes)) |  |

- flow (request-count): route tomcat.keepalive-page-assets.2 answers request 3 of a connection only
- flow (request-count): route tomcat.gzip-favicon-ico.0 answers request 1 of a connection only
- flow (request-count): route tomcat.keepalive-three-then-auth.1 answers request 2 of a connection only
- flow (request-count): route tomcat.browser-manager-html.0 answers request 1 of a connection only
- flow (request-count): route tomcat.keepalive-portal.1 answers request 2 of a connection only
- flow (request-count): route tomcat.inm-portal-css-site-css.0 answers request 1 of a connection only
- flow (request-count): route tomcat.get-close-portal-js-site-js.0 answers request 1 of a connection only
- flow (request-count): route tomcat.keepalive-portal.2 answers request 3 of a connection only
- flow (request-count): route tomcat.keepalive-page-assets.1 answers request 2 of a connection only
- flow (request-count): route tomcat.inm-tomcat-css.0 answers request 1 of a connection only
- flow (connection-policy): limits.max_request_line = 7916 bytes (largest accepted 7916, smallest refused 8316: HTTP/1.1 414 from tomcat/uri-8300, tomcat/uri-long); the answer is the route of the limit anomaly
- flow (connection-policy): limits.max_header_line = 7910 bytes (largest accepted 7910, smallest refused 8310: HTTP/1.1 400 from tomcat/header-8300, tomcat/header-long); the answer is the route of the limit anomaly
- flow (connection-policy-unknown): limits.max_head: no refusal observed (largest accepted 7984 bytes); engine default 65536
- flow (connection-policy): limits.max_headers = 98 header lines (largest accepted 98, smallest refused 107: HTTP/1.1 400 from tomcat/header-many, tomcat/headers-105); the answer is the route of the limit anomaly
- flow (connection-policy-unknown): limits.line_cutoff and limits.count_terminator: not observable (every oversized line was sent in one write and the sizes only bracket the limit); engine defaults (exceeded, terminator counted)
- flow (connection-policy-unknown): limits.max_leading_empty_lines: no refusal after more empty lines than were accepted (largest number of empty lines accepted 2); engine default, no limit
- flow (connection-policy-unknown): request line rejected before the head ended, not explained by any grammar component: tomcat/tls-on-http
- flow (connection-policy): non_http.request_line_rules: a line ending after the method is refused; no control byte in the target or the version; no separator after the version (judged when the request line ends: no refusal was captured before that; the reference answers before the head ends: tomcat/nmap-help; the reference refused with a closing 400 requests only the grammar tells from accepted ones: tomcat/cr-only, tomcat/request-line-garbage, tomcat/uri-space; no request it accepted breaks them)
- flow (connection-policy): parse.version = engine default (case-insensitive name false, 1 digit(s), leading zeros true): it reads and refuses as the reference did (RTSP/1.0 refused, SIP/2.0 refused)
- flow (connection-policy-unknown): timeouts.initial_idle: no connection without a request was closed by the reference
- flow (connection-policy-unknown): timeouts.header_min_rate: tomcat/partial-request-line, tomcat/partial-headers were given up later than 20021 ms, and no data rate rule explains every connection
- flow (connection-policy): timeouts.header = 20021 ms, close without an answer, from FirstByte (every incomplete head was sent at once: first byte and accept are not told apart) (shortest of 10 incomplete head(s) the reference closed)
- flow (connection-policy-unknown): timeouts.body: the reference gave up on no unfinished body
- flow (connection-policy): continue_when_body_arrived = send (the default): 100 Continue came although body bytes had come with the head (tomcat/post-root-expect, tomcat/post-root-expect, tomcat/post-root-expect, tomcat/post-root-expect, tomcat/post-root-expect)
- flow (connection-policy): linger: when unread, FIN first, then read and discard for at most 4 ms: the reference sent FIN within 4 ms of its answer while client bytes were unread (tomcat/chunk-bad, tomcat/cl-two, tomcat/cr-only, tomcat/header-8300, tomcat/header-long, tomcat/header-many and 15 more); how long it would keep reading a client that goes on sending is not observable through the lab gateway; 15 run(s) closed 19995–20018 ms after the answer instead (tomcat/huge-body-get, tomcat/huge-body-post, tomcat/partial-body): their routes hang until then
- flow (connection-policy): max_requests = 100 (the reference answered 100 of more complete requests, then closed: tomcat/pipelined-105)
- flow (connection-policy-unknown): half_close: no request followed by a client half close was captured
- flow (connection-policy-unknown): eof.incomplete_head: no incomplete head followed by a client half close was captured
- flow (connection-policy): last_request: the answer to request 100 is the previous answer with add Connection: close (tomcat/pipelined-105), then the connection closes
- flow (connection-policy): keep-alive idle timeout 20017 ms (shortest gap from the last response byte to the server's FIN in tomcat/keepalive-idle-close)
- flow (connection-policy): interim 100 Continue for Expect: 100-continue (requests declaring a body, version HTTP/1.1 and later) from tomcat/post-root-expect

Required persona facts:
- `admin_email`: persona fact admin_email
- `canonical_host`: host name the reference names without reading it from the request
- `city`: persona fact city
- `content_mtime.epoch_ms`: persona fact content_mtime.epoch_ms
- `content_mtime.http_date`: persona fact content_mtime.http_date
- `domain`: persona fact domain
- `organisation`: persona fact organisation
- `phone`: persona fact phone
- `server_name`: persona fact server_name
- `site_title`: persona fact site_title
- `tagline`: persona fact tagline
- error: tomcat/tls-head-close-portal-account-orders-jsp: 2 response messages for 1 requests (unsolicited data has no runtime form)
- error: tomcat/tls-on-http: 1 response messages for 0 requests (unsolicited data has no runtime form)
- error: tomcat/head-absent-portal-account-orders-jsp: 2 response messages for 1 requests (unsolicited data has no runtime form)
- error: tomcat/head-close-portal-account-orders-jsp: 2 response messages for 1 requests (unsolicited data has no runtime form)
- warning: host echo: not adopted for redirects like that of /manager: 1 Host value(s) captured, 2 needed
- warning: latency class query-get-absent-pair-index-jsp merged into query-get-absent-word-index-jsp: the same answer, and no request feature tells tomcat/query-get-absent-pair-index-jsp#0 from tomcat/query-get-absent-word-index-jsp#0
- warning: latency class query-get-close-pair-index-jsp merged into query-get-close-word-index-jsp: the same answer, and no request feature tells tomcat/query-get-close-pair-index-jsp#0 from tomcat/query-get-close-word-index-jsp#0
- warning: latency class query-get-absent-pair-portal-about-html merged into query-get-absent-word-portal-about-html: the same answer, and no request feature tells tomcat/query-get-absent-pair-portal-about-html#0 from tomcat/query-get-absent-word-portal-about-html#0
- warning: latency class query-get-close-pair-portal-about-html merged into query-get-close-word-portal-about-html: the same answer, and no request feature tells tomcat/query-get-close-pair-portal-about-html#0 from tomcat/query-get-close-word-portal-about-html#0
- warning: latency class query-get-absent-pair-portal-css-site-css merged into query-get-absent-word-portal-css-site-css: the same answer, and no request feature tells tomcat/query-get-absent-pair-portal-css-site-css#0 from tomcat/query-get-absent-word-portal-css-site-css#0
- warning: latency class query-get-close-pair-portal-css-site-css merged into query-get-close-word-portal-css-site-css: the same answer, and no request feature tells tomcat/query-get-close-pair-portal-css-site-css#0 from tomcat/query-get-close-word-portal-css-site-css#0
- warning: latency class query-get-absent-pair-tomcat-css merged into query-get-absent-word-tomcat-css: the same answer, and no request feature tells tomcat/query-get-absent-pair-tomcat-css#0 from tomcat/query-get-absent-word-tomcat-css#0
- warning: latency class query-get-close-pair-tomcat-css merged into query-get-close-word-tomcat-css: the same answer, and no request feature tells tomcat/query-get-close-pair-tomcat-css#0 from tomcat/query-get-close-word-tomcat-css#0
- warning: latency class keepalive-page-assets merged into keepalive-three-then-auth: the same answer, and no request feature tells tomcat/keepalive-page-assets#0 from tomcat/keepalive-three-then-auth#0
- warning: latency class keepalive-three-then-auth merged into root: the same answer, and no request feature tells tomcat/keepalive-three-then-auth#0 from tomcat/browser-root#0
- warning: latency class request-line-http09-headers merged into request-line-no-version: the same answer, and no request feature tells tomcat/request-line-http09-headers#0 from tomcat/request-line-no-version#0
- warning: latency class request-line-spaces merged into request-line-tab: the same answer, and no request feature tells tomcat/request-line-spaces#0 from tomcat/request-line-tab#0
- warning: latency class im-other-favicon-ico merged into ims-favicon-ico: the same answer, and no request feature tells tomcat/im-other-favicon-ico#0 from tomcat/ims-favicon-ico#0
- warning: latency class ims-favicon-ico merged into inm-favicon-ico: the same answer, and no request feature tells tomcat/ims-favicon-ico#0 from tomcat/inm-favicon-ico#0
- warning: latency class inm-favicon-ico merged into inm-head-favicon-ico: the same answer, and no request feature tells tomcat/inm-favicon-ico#0 from tomcat/inm-head-favicon-ico#0
- warning: latency class inm-head-favicon-ico merged into inm-other-favicon-ico: the same answer, and no request feature tells tomcat/inm-head-favicon-ico#0 from tomcat/inm-other-favicon-ico#0
- warning: latency class inm-other-favicon-ico merged into icon: the same answer, and no request feature tells tomcat/inm-other-favicon-ico#0 from tomcat/browser-favicon-ico#0
- warning: latency class keepalive-portal merged into portal-home: the same answer, and no request feature tells tomcat/keepalive-portal#0 from tomcat/browser-portal-slash#0
- warning: latency class get-ka-portal-about-html merged into ims-portal-about-html: the same answer, and no request feature tells tomcat/get-ka-portal-about-html#0 from tomcat/ims-portal-about-html#0
- warning: latency class ims-portal-about-html merged into inm-head-portal-about-html: the same answer, and no request feature tells tomcat/ims-portal-about-html#0 from tomcat/inm-head-portal-about-html#0
- warning: latency class inm-head-portal-about-html merged into inm-portal-about-html: the same answer, and no request feature tells tomcat/inm-head-portal-about-html#0 from tomcat/inm-portal-about-html#0
- warning: latency class protected-absent-portal-account-slash merged into scan-get-absent-portal-account-slash: the same answer, and no request feature tells tomcat/protected-absent-portal-account-slash#0 from tomcat/scan-get-absent-portal-account-slash#0
- warning: latency class protected-close-portal-account-slash merged into scan-get-close-portal-account-slash: the same answer, and no request feature tells tomcat/protected-close-portal-account-slash#0 from tomcat/scan-get-close-portal-account-slash#0
- warning: latency class get-absent-portal-account-orders-jsp merged into protected-absent-portal-account-orders-jsp: the same answer, and no request feature tells tomcat/get-absent-portal-account-orders-jsp#0 from tomcat/protected-absent-portal-account-orders-jsp#0
- warning: latency class get-close-portal-account-orders-jsp merged into protected-close-portal-account-orders-jsp: the same answer, and no request feature tells tomcat/get-close-portal-account-orders-jsp#0 from tomcat/protected-close-portal-account-orders-jsp#0
- warning: latency class get-ka-portal-account-orders-jsp merged into protected-ka-portal-account-orders-jsp: the same answer, and no request feature tells tomcat/get-ka-portal-account-orders-jsp#0 from tomcat/protected-ka-portal-account-orders-jsp#0
- warning: latency class protected-ka-portal-account-orders-jsp merged into session-login-flow: the same answer, and no request feature tells tomcat/protected-ka-portal-account-orders-jsp#0 from tomcat/session-login-flow#0
- warning: latency class tls-get-absent-portal-account-orders-jsp merged into tls-protected-absent-portal-account-orders-jsp: the same answer, and no request feature tells tomcat/tls-get-absent-portal-account-orders-jsp#0 from tomcat/tls-protected-absent-portal-account-orders-jsp#0
- warning: latency class tls-get-close-portal-account-orders-jsp merged into tls-protected-close-portal-account-orders-jsp: the same answer, and no request feature tells tomcat/tls-get-close-portal-account-orders-jsp#0 from tomcat/tls-protected-close-portal-account-orders-jsp#0
- warning: latency class tls-get-ka-portal-account-orders-jsp merged into tls-protected-ka-portal-account-orders-jsp: the same answer, and no request feature tells tomcat/tls-get-ka-portal-account-orders-jsp#0 from tomcat/tls-protected-ka-portal-account-orders-jsp#0
- warning: latency class tls-protected-ka-portal-account-orders-jsp merged into tls-session-login-flow: the same answer, and no request feature tells tomcat/tls-protected-ka-portal-account-orders-jsp#0 from tomcat/tls-session-login-flow#0
- warning: latency class api merged into idle: the same answer, and no request feature tells tomcat/get-ka-portal-api-status#0 from tomcat/keepalive-idle-close#0
- warning: latency class pipelined merged into pipelined-105: the same answer, and no request feature tells tomcat/pipelined#0 from tomcat/pipelined-105#0
- warning: latency class get-ka-portal-css-site-css merged into im-other-portal-css-site-css: the same answer, and no request feature tells tomcat/get-ka-portal-css-site-css#0 from tomcat/im-other-portal-css-site-css#0
- warning: latency class im-other-portal-css-site-css merged into ims-portal-css-site-css: the same answer, and no request feature tells tomcat/im-other-portal-css-site-css#0 from tomcat/ims-portal-css-site-css#0
- warning: latency class ims-portal-css-site-css merged into inm-head-portal-css-site-css: the same answer, and no request feature tells tomcat/ims-portal-css-site-css#0 from tomcat/inm-head-portal-css-site-css#0
- warning: latency class inm-head-portal-css-site-css merged into inm-other-portal-css-site-css: the same answer, and no request feature tells tomcat/inm-head-portal-css-site-css#0 from tomcat/inm-other-portal-css-site-css#0
- warning: latency class inm-other-portal-css-site-css merged into inm-portal-css-site-css: the same answer, and no request feature tells tomcat/inm-other-portal-css-site-css#0 from tomcat/inm-portal-css-site-css#0
- warning: latency class get-ka-tomcat-css merged into ims-tomcat-css: the same answer, and no request feature tells tomcat/get-ka-tomcat-css#0 from tomcat/ims-tomcat-css#0
- warning: latency class ims-tomcat-css merged into inm-head-tomcat-css: the same answer, and no request feature tells tomcat/ims-tomcat-css#0 from tomcat/inm-head-tomcat-css#0
- warning: latency class inm-head-tomcat-css merged into inm-tomcat-css: the same answer, and no request feature tells tomcat/inm-head-tomcat-css#0 from tomcat/inm-tomcat-css#0
- warning: latency class header-8300 merged into header-long: the same answer, and no request feature tells tomcat/header-8300#0 from tomcat/header-long#0
- warning: latency class uri-8300 merged into uri-long: the same answer, and no request feature tells tomcat/uri-8300#0 from tomcat/uri-long#0
- warning: latency class header-many merged into headers-105: the same answer, and no request feature tells tomcat/header-many#0 from tomcat/headers-105#0
- warning: head-as-get: not set: tomcat/tls-head-close-root and tomcat/tls-get-close-root are answered differently (header names or order)
