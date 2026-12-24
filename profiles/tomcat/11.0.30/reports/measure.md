# Fidelity gate of tomcat-11.0.30: **failed: bytes: 1351/1357 probes byte-identical after normalisation; replica answers 4410, misses 9; fingerprints: 2324/2329 probe fingerprints equal (http_server_headers, ja3s, jarm:https, tls_session, x509_shape; JA4S not computed; TCP/IP not compared); first difference: tomcat/head-absent-portal-account-orders-; detectors: 19 hit(s) in ports, protocols, limits; 8 of 8 check(s) ran; 0 finding(s) also on the reference; generalisation: 23/50 held-out probes, which the compiler never saw, byte-identical after normalisation**

Measured 2026-12-24T07:40:28Z by rsh-lab 0.1.0.

| Check | Required | State | Reason |
|---|---|---|---|
| tools | yes | incomplete | 1/1 tools with the same verdict (nmap: same verdict; whatweb: not run; nuclei: not run) |
| bytes | yes | failed | 1351/1357 probes byte-identical after normalisation; replica answers 4410, misses 9 |
| fingerprints | yes | failed | 2324/2329 probe fingerprints equal (http_server_headers, ja3s, jarm:https, tls_session, x509_shape; JA4S not computed; TCP/IP not compared); first difference: tomcat/head-absent-portal-account-orders- |
| detectors | yes | failed | 19 hit(s) in ports, protocols, limits; 8 of 8 check(s) ran; 0 finding(s) also on the reference |
| consistency | yes | passed | 1/1 relations between 2 services kept |
| timing | yes | not measured | refused: too noisy to judge: a shift of 1000 µs in manager-html alone would go unseen: the test finds a decoy that much slower in 0 % of splits of the reference's own samples (90 % needed) |
| generalisation | yes | failed | 23/50 held-out probes, which the compiler never saw, byte-identical after normalisation |

## tools

```text
measured 2026-12-24T07:43:00Z against tomcat-11.0.30/a
nmap: same verdict
whatweb: not run
  whatweb cand-gate-32493: the decoy handled no request while the tool ran against it: it was not reached
nuclei: not run
  nuclei cand-gate-32493: the decoy handled no request while the tool ran against it: it was not reached
```

## detectors

```text
measured 2026-12-24T07:43:00Z against tomcat-11.0.30/a
public-detectors: clean — nuclei's honeypot templates and UnaPibaGeek/honeypots-detection, against the reference and the decoy
ports: HIT — the ports of the bundle's surfaces against the reference's ports
  hit: the bundle's surfaces declare port(s) 18300, 18301, which the product does not offer (it offers 8080, 8443)
protocols: HIT — the reply class of greetings of other protocols on every port, and HTTP/2 after ALPN
  hit: http, SSH banner: reference HTTP 400, closed; decoy HTTP 404, closed
  hit: http, SMTP EHLO: reference a body without a status line, closed; decoy HTTP 404, left open
  hit: http, Redis PING: reference HTTP 400, closed; decoy HTTP 404, closed
  hit: http, RTSP OPTIONS: reference HTTP 400, closed; decoy HTTP 404, left open
  hit: http, TLS ClientHello: reference HTTP 400, closed; decoy HTTP 404, closed
  hit: http, RDP connection request: reference HTTP 400, closed; decoy HTTP 404, closed
  hit: http, binary noise: reference HTTP 400, closed; decoy HTTP 404, closed
  hit: https, SSH banner: reference HTTP 400, closed; decoy HTTP 404, closed
  hit: https, SMTP EHLO: reference a body without a status line, closed; decoy HTTP 404, left open
  hit: https, Redis PING: reference HTTP 400, closed; decoy HTTP 404, closed
  hit: https, RTSP OPTIONS: reference HTTP 400, closed; decoy HTTP 404, left open
  hit: https, TLS ClientHello: reference HTTP 400, closed; decoy HTTP 404, closed
  hit: https, RDP connection request: reference HTTP 400, closed; decoy HTTP 404, closed
  hit: https, binary noise: reference HTTP 400, closed; decoy HTTP 404, closed
versions: clean — for each decoy: Server headers and error pages against the bundle's version; Date, Last-Modified and ETag of the front page, the pages it links to and errors; validity and names of the certificate
per-install: clean — for each decoy: certificate and serial, private keys and certificates in the bundle's files, cookies
shared: clean — certificates, statuses, headers and bodies of two decoys against two references, whole and value by value
authentication: clean — 12 wrong HTTP Basic passwords on each protected path
limits: HIT — long targets and headers, many headers, a huge body, 1100 pipelined requests, 200 idle connections, stalled requests and idle keep-alive connections
  hit: request target of 4096 bytes: reference HTTP 404, closed; decoy HTTP 404, left open
  hit: request target of 8100 bytes: reference HTTP 404, closed; decoy HTTP 414, closed
  hit: header value of 8100 bytes: reference HTTP 200, closed; decoy HTTP 400, closed
  hit: a body never finished: reference HTTP 200, closed after 20 s; decoy no answer, closed after 60 s
not automated (docs/03 §12):
  hosting network, reverse DNS and neighbouring addresses plausible for the persona
  how public search engines tag a deployed decoy
  no more vulnerable than a real host of that patch level (covered only as far as the tool verdicts report vulnerabilities)
```

## timing

```text
measured 2026-12-24T07:43:00Z against tomcat-11.0.30/a
too noisy to judge: a shift of 1000 µs in manager-html alone would go unseen: the test finds a decoy that much slower in 0 % of splits of the reference's own samples (90 % needed)
test: interleaved rounds of reference, reference again (control) and decoy in random order; two-sample Kolmogorov-Smirnov per route class (exact), Holm-Bonferroni over the classes and the van Elteren omnibus, family-wise level 0.05; at least 20 samples per class and arm. Refused when the control differs from the reference; when a shift of 1000 µs in one class alone, either way, is found in fewer than 90 % of 200 random splits of the reference's samples at the strictest level of the family; when the two sets of the reference have medians more than 1000 µs apart (for a pass: in any class; for a failure: in every class it rests on); and no pass when a decoy median is more than 1000 µs from the reference's
class api: n=40, median µs reference 4266 (IQR 9923), control 5257, decoy 3523 (profile's class 3586); p 1.0000 (no difference)
class forbidden: n=40, median µs reference 7157 (IQR 7588), control 6733, decoy 5657 (profile's class 3206); p 1.0000 (no difference)
class icon: n=40, median µs reference 5106 (IQR 9295), control 4608, decoy 4557 (profile's class 3440); p 1.0000 (no difference)
class login-form: n=40, median µs reference 6263 (IQR 8016), control 5929, decoy 7153 (profile's class 3501); p 1.0000 (no difference)
class manager-html: n=40, median µs reference 10303 (IQR 12995), control 8352, decoy 4520 (profile's class 3079); p 0.8737 (no difference)
class notfound: n=40, median µs reference 4943 (IQR 7900), control 7999, decoy 8083 (profile's class 4563); p 1.0000 (no difference)
class portal-home: n=40, median µs reference 5674 (IQR 7616), control 6682, decoy 5836 (profile's class 3116); p 1.0000 (no difference)
class root: n=40, median µs reference 6273 (IQR 8703), control 3482, decoy 3801 (profile's class 3099); p 1.0000 (no difference)
class tls-login-form: n=40, median µs reference 5342 (IQR 7756), control 4133, decoy 4387 (profile's class 1072); p 0.8737 (no difference)
class tls-manager-html: n=40, median µs reference 4805 (IQR 6745), control 5370, decoy 1182 (profile's class 1082); p 0.0007 (differs)
```
