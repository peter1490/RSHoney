# Build

Bundle `profiles/nginx/1.30.9/bundle` (manifest 3731b58f9515), replica 127.0.0.1:60901: **Fail**. Runtime answers 3840, misses 0.

Timing: not measured (response times were not compared; run with `--timing`).

| check | recorded in the bundle | detail |
|---|---|---|
| tools | not measured | build runs no external tool |
| bytes | passed | 1796/1796 probes byte-identical after normalisation; replica answers 3840, misses 0 |
| fingerprints | failed | 3350/3352 probe fingerprints equal (http_server_headers, ja3s, jarm:https, tls_session, x509_shape; JA4S not computed; TCP/IP not compared); first difference: http-core/(jarm) jarm:https |
| detectors | not measured | rsh-lab runs no honeypot detector |
| consistency | passed | 6/6 relations between 2 services kept |
| timing | not measured | response times were not measured |
| generalisation | failed | 35/53 held-out probes, which the compiler never saw, byte-identical after normalisation |

Release gate: **failed**.

- http-core: byte parity 176/176, timing not measured, gate Fail (bytes: passed; tools: not measured (waived); timing: not measured; fingerprints: failed; detectors: not measured (waived); consistency: not measured (waived))
- http-class: byte parity 233/233, timing not measured, gate Incomplete (bytes: passed; tools: not measured (waived); timing: not measured; fingerprints: passed; detectors: not measured (waived); consistency: not measured (waived))
- http-forms: byte parity 505/505, timing not measured, gate Incomplete (bytes: passed; tools: not measured (waived); timing: not measured; fingerprints: passed; detectors: not measured (waived); consistency: not measured (waived))
- http-forms-tls: byte parity 505/505, timing not measured, gate Fail (bytes: passed; tools: not measured (waived); timing: not measured; fingerprints: failed; detectors: not measured (waived); consistency: not measured (waived))
- http-state: byte parity 22/22, timing not measured, gate Incomplete (bytes: passed; tools: not measured (waived); timing: not measured; fingerprints: passed; detectors: not measured (waived); consistency: not measured (waived))
- http-malformed: byte parity 149/149, timing not measured, gate Incomplete (bytes: passed; tools: not measured (waived); timing: not measured; fingerprints: passed; detectors: not measured (waived); consistency: not measured (waived))
- http-known: byte parity 206/206, timing not measured, gate Incomplete (bytes: passed; tools: not measured (waived); timing: not measured; fingerprints: passed; detectors: not measured (waived); consistency: not measured (waived))

Probes: class 630, exact 971, parametric 179, policy 11, tls 5.

## Held-out probes

Probes the compiler never saw.

- http-holdout: byte parity 35/53

| probe | first difference |
|---|---|
| http-holdout/about-10-keep-alive-cased | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/js-10-keep-alive-cased | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/css-head-10-ka | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/sitemap-get-10-close | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/about-post | m0/status : bytes differ at byte 0 (expected HTTP/1.1 405 Not Allowed\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/csv-head-iphost | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/dir-assets | m0/status : bytes differ at byte 0 (expected HTTP/1.1 301 Moved Permanently\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/dir-assets-css | m0/status : bytes differ at byte 0 (expected HTTP/1.1 301 Moved Permanently\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/dir-archive-head | m0/status : bytes differ at byte 0 (expected HTTP/1.1 301 Moved Permanently\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/dir-assets-img | m0/status : bytes differ at byte 0 (expected HTTP/1.1 301 Moved Permanently\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/norm-dot | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/norm-slashes | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/norm-encoded | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/norm-dotdot | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/expect-head | m0/status : bytes differ at byte 0 (expected HTTP/1.1 100 Continue\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/expect-other | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/put-shell | m0/status : bytes differ at byte 0 (expected HTTP/1.1 405 Not Allowed\r\n, got HTTP/1.1 404 Not Found\r\n) |
| http-holdout/delete-index | m0/status : bytes differ at byte 0 (expected HTTP/1.1 405 Not Allowed\r\n, got HTTP/1.1 404 Not Found\r\n) |

Not measured: tools: build runs no external tool; detectors: rsh-lab runs no honeypot detector; timing: response times were not measured.
