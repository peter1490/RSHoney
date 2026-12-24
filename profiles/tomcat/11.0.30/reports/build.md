# Build

Bundle `profiles/tomcat/11.0.30/bundle` (manifest cae987326401), replica 127.0.0.1:46667: **Fail**. Runtime answers 7986, misses 12.

Timing: not measured (response times were not compared; run with `--timing`).

| check | recorded in the bundle | detail |
|---|---|---|
| tools | not measured | build runs no external tool |
| bytes | failed | 2512/2523 probes byte-identical after normalisation; replica answers 7986, misses 12 |
| fingerprints | failed | 4929/4935 probe fingerprints equal (http_server_headers, ja3s, jarm:https, tls_session, x509_shape; JA4S not computed; TCP/IP not compared); first difference: tomcat/a-tls-head-absent-portal-account-orders-jsp http_server_headers@1 |
| detectors | not measured | rsh-lab runs no honeypot detector |
| consistency | passed | 3/3 relations between 2 services kept |
| timing | not measured | response times were not measured |
| generalisation | failed | 24/50 held-out probes, which the compiler never saw, byte-identical after normalisation |

Release gate: **failed**.

- tomcat: byte parity 2512/2523, timing not measured, gate Fail (bytes: failed; tools: not measured (waived); timing: not measured; fingerprints: failed; detectors: not measured (waived); consistency: not measured (waived))

Probes: class 359, exact 1547, failed 12, parametric 598, policy 4, tls 3.

| probe | compiled | first difference |
|---|---|---|
| tomcat/a-tls-head-close-portal-account-orders-jsp | failed | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 \r\n, got HTTP/1.1 404 \r\n) |
| tomcat/a-tls-head-absent-portal-account-orders-jsp | failed | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 \r\n, got HTTP/1.1 404 \r\n) |
| tomcat/a-tls-partial-body | exact | : connection outcome differs (expected timeout by None, got fin by Server) |
| tomcat/a-tls-keepalive-idle-open | exact | : connection outcome differs (expected timeout by None, got fin by Server) |
| tomcat/a-tls-partial-request-line-open | failed | : connection outcome differs (expected timeout by None, got fin by Server) |
| tomcat/a-tls-partial-headers-open | failed | : connection outcome differs (expected timeout by None, got fin by Server) |
| tomcat/a-tls-partial-headers-close | failed | - |
| tomcat/tls-port-ehlo | tls | : the TLS flight differs (expected record 21 0303;alert 2 80;, got record 21 0301;alert 2 80;) |
| tomcat/tls-port-rtsp | tls | : the TLS flight differs (expected record 21 0303;alert 2 80;, got HTTP/1.1 400 \r\nContent-Type: text/plain;charset=UTF-8\r\nConnection: close\r\n\r\nBad Request\r\nThis combin…(+38 bytes)) |
| tomcat/tls-on-http | failed | : connection outcome differs (expected fin by Server, got timeout by None) |
| tomcat/head-absent-portal-account-orders-jsp | failed | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 \r\n, got HTTP/1.1 404 \r\n) |
| tomcat/head-close-portal-account-orders-jsp | failed | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 \r\n, got HTTP/1.1 404 \r\n) |

## Held-out probes

Probes the compiler never saw.

- tomcat-holdout: byte parity 24/50

| probe | first difference |
|---|---|
| tomcat-holdout/tls-protected-http10 | m0/h/set-cookie/0 [tls-protected-http10/1/m0/h/set-cookie/0/0]: bytes differ at byte 23 (expected ; Path=/portal; Secure; HttpOnly\r\n, got F226299B47D07AC471C53AF7160EDF77; Path=/portal; HttpOnly\r\n) |
| tomcat-holdout/tls-missing | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 776\r\n, got Content-Length: 762\r\n) |
| tomcat-holdout/manager-path-parameter | m0/status : bytes differ at byte 0 (expected HTTP/1.1 400 \r\n, got HTTP/1.1 404 \r\n) |
| tomcat-holdout/manager-trailing-parameter | m0/status : bytes differ at byte 0 (expected HTTP/1.1 302 \r\n, got HTTP/1.1 404 \r\n) |
| tomcat-holdout/manager-jsessionid | m0/status : bytes differ at byte 0 (expected HTTP/1.1 401 \r\n, got HTTP/1.1 404 \r\n) |
| tomcat-holdout/portal-upper | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 763\r\n, got Content-Length: 762\r\n) |
| tomcat-holdout/portal-session-id | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 \r\n, got HTTP/1.1 404 \r\n) |
| tomcat-holdout/about-head-10 | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 \r\n, got HTTP/1.1 404 \r\n) |
| tomcat-holdout/tomcat-svg-range | m0/status : bytes differ at byte 0 (expected HTTP/1.1 206 \r\n, got HTTP/1.1 200 \r\n) |
| tomcat-holdout/examples-session | m0/status : bytes differ at byte 0 (expected HTTP/1.1 403 \r\n, got HTTP/1.1 404 \r\n) |
| tomcat-holdout/login-http10 | m0/status : bytes differ at byte 0 (expected HTTP/1.1 200 \r\n, got HTTP/1.1 404 \r\n) |
| tomcat-holdout/cve-put-jsp-space | m0/status : bytes differ at byte 0 (expected HTTP/1.1 405 \r\n, got HTTP/1.1 404 \r\n) |
| tomcat-holdout/delete-portal-page | m0/status : bytes differ at byte 0 (expected HTTP/1.1 405 \r\n, got HTTP/1.1 404 \r\n) |
| tomcat-holdout/shellshock-root | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 772\r\n, got Content-Length: 762\r\n) |
| tomcat-holdout/missing-invoker-jmxinvokerservlet | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 781\r\n, got Content-Length: 762\r\n) |
| tomcat-holdout/missing-jmx-console-slash | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 768\r\n, got Content-Length: 762\r\n) |
| tomcat-holdout/missing-web-console-slash | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 768\r\n, got Content-Length: 762\r\n) |
| tomcat-holdout/missing-struts2-showcase-slash | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 773\r\n, got Content-Length: 762\r\n) |
| tomcat-holdout/missing-axis2-axis2-admin-slash | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 778\r\n, got Content-Length: 762\r\n) |
| tomcat-holdout/missing-console-login-loginform-jsp | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 766\r\n, got Content-Length: 762\r\n) |
| tomcat-holdout/missing-owa-auth-logon-aspx | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 779\r\n, got Content-Length: 762\r\n) |
| tomcat-holdout/missing-solr-admin-cores | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 776\r\n, got Content-Length: 762\r\n) |
| tomcat-holdout/missing-vendor-phpunit-phpunit-src-util-php-eval-stdin-php | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 826\r\n, got Content-Length: 762\r\n) |
| tomcat-holdout/missing-tomcat-manager-html | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 779\r\n, got Content-Length: 762\r\n) |
| tomcat-holdout/missing-manager-deploy | m0/h/content-type/0 : bytes differ at byte 0 (expected Content-Type: text/html;charset=UTF-8\r\n, got Content-Type: text/html;charset=utf-8\r\n) |
| tomcat-holdout/missing-shell-war | m0/h/content-length/0 : bytes differ at byte 0 (expected Content-Length: 761\r\n, got Content-Length: 762\r\n) |

Not measured: tools: build runs no external tool; detectors: rsh-lab runs no honeypot detector; timing: response times were not measured.
