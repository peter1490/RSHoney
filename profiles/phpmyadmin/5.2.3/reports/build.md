# Build

Bundle `profiles/phpmyadmin/5.2.3/bundle` (manifest 8e93bb922230), replica 127.0.0.1:35085: **Fail**. Runtime answers 1798, misses 0.

Timing: not measured (response times were not compared; run with `--timing`).

| check | recorded in the bundle | detail |
|---|---|---|
| tools | not measured | build runs no external tool |
| bytes | failed | 747/754 probes byte-identical after normalisation; replica answers 1798, misses 0 |
| fingerprints | failed | 1120/1126 probe fingerprints equal (http_server_headers, ja3s, jarm:https, tls_session, x509_shape; JA4S not computed; TCP/IP not compared); first difference: phpmyadmin/fail-bad-token http_server_headers@3 |
| detectors | not measured | rsh-lab runs no honeypot detector |
| consistency | passed | 8/8 relations between 2 services kept |
| timing | not measured | response times were not measured |
| generalisation | failed | 12/38 held-out probes, which the compiler never saw, byte-identical after normalisation |

Release gate: **failed**.

- phpmyadmin: byte parity 747/754, timing not measured, gate Fail (bytes: failed; tools: not measured (waived); timing: not measured; fingerprints: failed; detectors: not measured (waived); consistency: not measured (waived))

Probes: class 25, exact 688, failed 9, parametric 30, policy 2.

| probe | compiled | first difference |
|---|---|---|
| phpmyadmin/fail-admin | failed | - |
| phpmyadmin/fail-no-token | failed | m0/h/set-cookie/0 [fail-no-token/3/m0/h/set-cookie/0/0]: bytes differ at byte 23 (expected 9b499c2802b63a455892eb396f15c35d; path=/; HttpOnly; SameSite=Strict\r\n, got 28f85b62bb33a9d0d6aa827997736d6b; path=/; HttpOnly; SameSite=Strict\r\n) |
| phpmyadmin/fail-session-no-token | failed | m0/body : bytes differ at line 1, byte 0 (expected 481b\r\n<!doctype html>\n<html lang="en" dir="ltr">\n<head>\n  <meta charset="utf-8">\n  <meta name=…, got 49f1\r\n<!doctype html>\n<html lang="en" dir="ltr">\n<head>\n  <meta charset="utf-8">\n  <meta name="viewp…(+18842 bytes)) |
| phpmyadmin/fail-bad-token | failed | m0/body : bytes differ at line 1, byte 0 (expected 481b\r\n<!doctype html>\n<html lang="en" dir="ltr">\n<head>\n  <meta charset="utf-8">\n  <meta name=…, got 49f1\r\n<!doctype html>\n<html lang="en" dir="ltr">\n<head>\n  <meta charset="utf-8">\n  <meta name="viewp…(+18842 bytes)) |
| phpmyadmin/fail-quote | failed | m0/body : bytes differ at line 1, byte 0 (expected 4a08\r\n<!doctype html>\n<html lang="en" dir="ltr">\n<head>\n  <meta charset="utf-8">\n  <meta name=…, got 4a09\r\n<!doctype html>\n<html lang="en" dir="ltr">\n<head>\n  <meta charset="utf-8">\n  <meta name="viewp…(+18866 bytes)) |
| phpmyadmin/root-revisit | failed | m0/h/set-cookie/0 [root-revisit/3/m0/h/set-cookie/0/0]: bytes differ at byte 23 (expected 964c9cece43612c8a60a4983514487fd; path=/; HttpOnly; SameSite=Strict\r\n, got f3e128f5e287e16a75043bf1ff73f7c8; path=/; HttpOnly; SameSite=Strict\r\n) |
| phpmyadmin/tls-root-revisit | failed | m0/h/set-cookie/0 [tls-root-revisit/3/m0/h/set-cookie/0/0]: bytes differ at byte 38 (expected 681a29d732c13a31ae51a89dedbefc4f; path=/; secure; HttpOnly; SameSite=Strict\r\n, got 8ca8ad166eefd53447d570797a9e019f; path=/; secure; HttpOnly; SameSite=Strict\r\n) |
| phpmyadmin/tls-fail-admin | failed | - |
| phpmyadmin/tls-fail-no-token | failed | m0/h/set-cookie/0 [tls-fail-no-token/3/m0/h/set-cookie/0/0]: bytes differ at byte 38 (expected ffbdd94464c4d5ec0903bd9241504d3e; path=/; secure; HttpOnly; SameSite=Strict\r\n, got d8241f54aee71297782c1181dd41bc18; path=/; secure; HttpOnly; SameSite=Strict\r\n) |

## Held-out probes

Probes the compiler never saw.

- phpmyadmin-holdout: byte parity 12/38

| probe | first difference |
|---|---|
| phpmyadmin-holdout/mysqladmin-head | : connection outcome differs (expected fin by Server, got open by None) |
| phpmyadmin-holdout/route-variables | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/route-structure-is | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/lang-es-query | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/css-plain | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/readme-query-ka | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/changelog-head-ka | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/favicon-ten-ka | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/package-ims | m0/status : bytes differ at byte 0 (expected HTTP/1.1 304 Not Modified\r\n, got HTTP/1.1 200 OK\r\n) |
| phpmyadmin-holdout/readme-encoded | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/changelog-dot | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/index-double-slash | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/missing-ten-ka | m0/headers : missing header keep-alive (expected -, got -) |
| phpmyadmin-holdout/patch-root | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/search-root | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/js-noslash-ten | : connection outcome differs (expected fin by Server, got open by None) |
| phpmyadmin-holdout/forbidden-img | m0/status : bytes differ at byte 0 (expected HTTP/1.1 403 Forbidden\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/forbidden-composer | m0/status : bytes differ at byte 0 (expected HTTP/1.1 403 Forbidden\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/autoload-real | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/doc-glossary | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/logo-left | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/url-php-other | m0/status : bytes differ at byte 0 (expected HTTP/1.1 302 Found\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/post-without-get | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/tls-changelog-ten | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 OK\r\n, got HTTP/1.1 404 Not Found\r\n) |
| phpmyadmin-holdout/tls-missing-asp | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 331\r\n, got Content-Length: 330\r\n) |
| phpmyadmin-holdout/tls-fail-ten | m0/h/set-cookie/0 : bytes differ at byte 0 (expected Set-Cookie: __Secure-phpMyAdmin_https=⟨random HexLower len 32 Hex⟩; path=/; secure; HttpOnly; SameSi…, got Set-Cookie: phpMyAdmin=bc2392b97cb14d264b4cc8ba7c454846; path=/; HttpOnly; SameSite=Strict\r\n) |

Not measured: tools: build runs no external tool; detectors: rsh-lab runs no honeypot detector; timing: response times were not measured.
