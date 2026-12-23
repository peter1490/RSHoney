# Build

Bundle `profiles/apache-httpd/2.4.72/bundle` (manifest 298b17ab0b1d), replica 127.0.0.1:60905: **Fail**. Runtime answers 3740, misses 38.

Timing: not measured (response times were not compared; run with `--timing`).

| check | recorded in the bundle | detail |
|---|---|---|
| tools | not measured | build runs no external tool |
| bytes | failed | 1791/1796 probes byte-identical after normalisation; replica answers 3740, misses 38 |
| fingerprints | failed | 3313/3319 probe fingerprints equal (http_server_headers, ja3s, jarm:https, tls_session, x509_shape; JA4S not computed; TCP/IP not compared); first difference: http-core/(jarm) jarm:https |
| detectors | not measured | rsh-lab runs no honeypot detector |
| consistency | passed | 6/6 relations between 2 services kept |
| timing | not measured | response times were not measured |
| generalisation | failed | 26/53 held-out probes, which the compiler never saw, byte-identical after normalisation |

Release gate: **failed**.

- http-core: byte parity 175/176, timing not measured, gate Fail (bytes: failed; tools: not measured (waived); timing: not measured; fingerprints: failed; detectors: not measured (waived); consistency: not measured (waived))
- http-class: byte parity 233/233, timing not measured, gate Incomplete (bytes: passed; tools: not measured (waived); timing: not measured; fingerprints: passed; detectors: not measured (waived); consistency: not measured (waived))
- http-forms: byte parity 505/505, timing not measured, gate Incomplete (bytes: passed; tools: not measured (waived); timing: not measured; fingerprints: passed; detectors: not measured (waived); consistency: not measured (waived))
- http-forms-tls: byte parity 505/505, timing not measured, gate Fail (bytes: passed; tools: not measured (waived); timing: not measured; fingerprints: failed; detectors: not measured (waived); consistency: not measured (waived))
- http-state: byte parity 22/22, timing not measured, gate Incomplete (bytes: passed; tools: not measured (waived); timing: not measured; fingerprints: passed; detectors: not measured (waived); consistency: not measured (waived))
- http-malformed: byte parity 145/149, timing not measured, gate Fail (bytes: failed; tools: not measured (waived); timing: not measured; fingerprints: failed; detectors: not measured (waived); consistency: not measured (waived))
- http-known: byte parity 206/206, timing not measured, gate Incomplete (bytes: passed; tools: not measured (waived); timing: not measured; fingerprints: passed; detectors: not measured (waived); consistency: not measured (waived))

Probes: class 582, exact 987, failed 7, parametric 174, policy 42, tls 4.

| probe | compiled | first difference |
|---|---|---|
| http-core/post-expect-100 | failed | - |
| http-core/tls-idle | tls | : connection outcome differs (expected timeout by None, got fin by Server) |
| http-malformed/cl-long-wait | failed | : expected a HTTP response (expected -, got (no bytes)) |
| http-malformed/partial-request-line | failed | - |
| http-malformed/partial-headers | failed | : expected a HTTP response (expected -, got (no bytes)) |
| http-malformed/slowloris-25s | failed | m0/status : bytes differ at byte 0 (expected HTTP/1.1 408 Request Timeout\r\n, got HTTP/1.1 200 OK\r\n) |
| http-malformed/slow-body | failed | m0/status : bytes differ at byte 0 (expected HTTP/1.1 408 Request Timeout\r\n, got HTTP/1.1 200 OK\r\n) |

## Held-out probes

Probes the compiler never saw.

- http-holdout: byte parity 26/53

| probe | first difference |
|---|---|
| http-holdout/missing-get-absent-admin | : connection outcome differs (expected open by None, got fin by Server) |
| http-holdout/missing-get-iphost-api-v1-users | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 328\r\n, got Content-Length: 325\r\n) |
| http-holdout/missing-get-headers-server-status | : connection outcome differs (expected open by None, got fin by Server) |
| http-holdout/missing-get-absent-manager-html | : connection outcome differs (expected open by None, got fin by Server) |
| http-holdout/missing-get-iphost-console | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 328\r\n, got Content-Length: 325\r\n) |
| http-holdout/missing-get-headers-shell-jsp | : connection outcome differs (expected open by None, got fin by Server) |
| http-holdout/about-10-keep-alive-cased | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/js-10-keep-alive-cased | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/css-head-10-ka | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/sitemap-get-10-close | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/about-post | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/csv-head-iphost | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/dir-assets | m0/status : bytes differ at byte 0 (expected HTTP/1.1 301 Moved Permanently\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/dir-assets-css | m0/status : bytes differ at byte 0 (expected HTTP/1.1 301 Moved Permanently\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/dir-archive-head | m0/status : bytes differ at byte 0 (expected HTTP/1.1 301 Moved Permanently\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/dir-assets-img | m0/status : bytes differ at byte 0 (expected HTTP/1.1 301 Moved Permanently\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/norm-dot | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/norm-slashes | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/norm-encoded | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/norm-dotdot | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/bad-percent-q9 | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 374\r\n, got Content-Length: 375\r\n) |
| http-holdout/bad-percent-alone | m0/status : bytes differ at byte 0 (expected HTTP/1.1 400 Bad Request\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/expect-head | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/expect-other | m0/status : bytes differ at byte 0 (expected HTTP/1.1 417 Expectation Failed\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/options-about | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/put-shell | m0/status : bytes differ at byte 0 (expected HTTP/1.1 405 Method Not Allowed\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/delete-index | m0/status : bytes differ at byte 0 (expected HTTP/1.1 405 Method Not Allowed\r\n, got HTTP/1.1 404 Not Found\r\n) |

Not measured: tools: build runs no external tool; detectors: rsh-lab runs no honeypot detector; timing: response times were not measured.
