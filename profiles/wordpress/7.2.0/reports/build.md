# Build

Bundle `profiles/wordpress/7.2.0/bundle` (manifest 2580b622d8b7), replica 127.0.0.1:57984: **Fail**. Runtime answers 2331, misses 0.

Timing: not measured (response times were not compared; run with `--timing`).

| check | recorded in the bundle | detail |
|---|---|---|
| tools | not measured | build runs no external tool |
| bytes | failed | 775/776 probes byte-identical after normalisation; replica answers 2331, misses 0 |
| fingerprints | failed | 2265/2267 probe fingerprints equal (http_server_headers, ja3s, jarm:https, tls_session, x509_shape; JA4S not computed; TCP/IP not compared); first difference: wordpress-forms-tls/(jarm) jarm:https |
| detectors | not measured | rsh-lab runs no honeypot detector |
| consistency | passed | 6/6 relations between 2 services kept |
| timing | not measured | response times were not measured |
| generalisation | failed | 9/18 held-out probes, which the compiler never saw, byte-identical after normalisation |

Release gate: **failed**.

- wordpress: byte parity 241/242, timing not measured, gate Fail (bytes: failed; tools: not measured (waived); timing: not measured; fingerprints: failed; detectors: not measured (waived); consistency: not measured (waived))
- wordpress-forms: byte parity 267/267, timing not measured, gate Incomplete (bytes: passed; tools: not measured (waived); timing: not measured; fingerprints: passed; detectors: not measured (waived); consistency: not measured (waived))
- wordpress-forms-tls: byte parity 267/267, timing not measured, gate Fail (bytes: passed; tools: not measured (waived); timing: not measured; fingerprints: failed; detectors: not measured (waived); consistency: not measured (waived))

Probes: class 168, exact 584, failed 1, parametric 23.

| probe | compiled | first difference |
|---|---|---|
| wordpress/xmlrpc-unknown | failed | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 435\r\n, got Content-Length: 181\r\n) |

## Held-out probes

Probes the compiler never saw.

- wordpress-holdout: byte parity 9/18

| probe | first difference |
|---|---|
| wordpress-holdout/missing-get-absent-admin | m0/status : bytes differ at byte 0 (expected HTTP/1.1 302 Found\r\n, got HTTP/1.1 404 Not Found\r\n) |
| wordpress-holdout/missing-head-close-phpmyadmin-index-php | m0/status : bytes differ at byte 0 (expected HTTP/1.1 301 Moved Permanently\r\n, got HTTP/1.1 404 Not Found\r\n) |
| wordpress-holdout/missing-get-iphost-server-status | m0/status : bytes differ at byte 0 (expected HTTP/1.1 403 Forbidden\r\n, got HTTP/1.1 404 Not Found\r\n) |
| wordpress-holdout/license-get | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| wordpress-holdout/content-dir | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| wordpress-holdout/xmlrpc-get | m0/status : bytes differ at byte 0 (expected HTTP/1.1 405 Method Not Allowed\r\n, got HTTP/1.1 404 Not Found\r\n) |
| wordpress-holdout/author-2 | m0/status : bytes differ at byte 0 (expected HTTP/1.1 301 Moved Permanently\r\n, got HTTP/1.1 404 Not Found\r\n) |
| wordpress-holdout/includes-dir | m0/status : bytes differ at byte 0 (expected HTTP/1.1 301 Moved Permanently\r\n, got HTTP/1.1 404 Not Found\r\n) |
| wordpress-holdout/root-iphost | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |

Not measured: tools: build runs no external tool; detectors: rsh-lab runs no honeypot detector; timing: response times were not measured.
