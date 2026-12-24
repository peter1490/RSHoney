# Fidelity gate of tomcat-11.0.30: **failed: bytes: 1828/1839 probes byte-identical after normalisation; replica answers 5856, misses 12; fingerprints: 3715/3721 probe fingerprints equal (http_server_headers, ja3s, jarm:https, tls_session, x509_shape; JA4S not computed; TCP/IP not compared); first difference: tomcat/head-absent-portal-account-orders-; detectors: 19 hit(s) in ports, protocols, limits; 8 of 8 check(s) ran; 0 finding(s) also on the reference; generalisation: 24/50 held-out probes, which the compiler never saw, byte-identical after normalisation**

Measured 2026-12-24T13:50:28Z by rsh-lab 0.1.0.

| Check | Required | State | Reason |
|---|---|---|---|
| tools | yes | incomplete | 1/1 tools with the same verdict (nmap: same verdict; whatweb: not run; nuclei: not run) |
| bytes | yes | failed | 1828/1839 probes byte-identical after normalisation; replica answers 5856, misses 12 |
| fingerprints | yes | failed | 3715/3721 probe fingerprints equal (http_server_headers, ja3s, jarm:https, tls_session, x509_shape; JA4S not computed; TCP/IP not compared); first difference: tomcat/head-absent-portal-account-orders- |
| detectors | yes | failed | 19 hit(s) in ports, protocols, limits; 8 of 8 check(s) ran; 0 finding(s) also on the reference |
| consistency | yes | passed | 3/3 relations between 2 services kept |
| timing | yes | not measured | refused: too noisy to judge: the floor of the decoy's path was 3976 µs before the rounds and 493 µs after them, so its answers may have been padded to the wrong time |
| generalisation | yes | failed | 24/50 held-out probes, which the compiler never saw, byte-identical after normalisation |

## tools

```text
measured 2026-12-24T13:59:01Z against tomcat-11.0.30/a
nmap: same verdict
whatweb: not run
  whatweb cand-gate-3728: the decoy handled no request while the tool ran against it: it was not reached
nuclei: not run
  nuclei cand-gate-3728: the decoy handled no request while the tool ran against it: it was not reached
```

## detectors

```text
measured 2026-12-24T13:59:01Z against tomcat-11.0.30/a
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
measured 2026-12-24T13:59:01Z against tomcat-11.0.30/a
too noisy to judge: the floor of the decoy's path was 3976 µs before the rounds and 493 µs after them, so its answers may have been padded to the wrong time
test: interleaved rounds of reference, reference again (control) and decoy in random order, with a wait of 5 s for the first byte; a round in which the decoy does not do what both sessions against the reference do (answer, end without an answer, send nothing) is a failure when the reference never differs from itself or differs in clearly fewer rounds (Fisher's exact test, one-sided, level 0.05), and is refused otherwise; a round in which the reference differs from itself, or sends nothing where the decoy does something, refuses; two-sample Kolmogorov-Smirnov per route class (exact), Holm-Bonferroni over the classes and the van Elteren omnibus, family-wise level 0.05; at least 20 samples per class and arm. Refused when the control differs from the reference; when a shift of 1000 µs in one class alone, either way, is found in fewer than 90 % of 200 random splits of the reference's samples at the strictest level of the family; when the two sets of the reference have medians more than 1000 µs apart (for a pass: in any class; for a failure: in every class it rests on); and no pass when a decoy median is more than 1000 µs from the reference's; and refused when the floor of the decoy's path, by which its answers are padded, differs before and after the rounds by more than half that shift
class api: n=40, median µs reference 1555 (IQR 654), control 1608, decoy 1000 (profile's class 2672); p 0.0151 (differs)
class forbidden: n=40, median µs reference 1540 (IQR 716), control 1653, decoy 1066 (profile's class 2494); p 0.0151 (differs)
class icon: n=40, median µs reference 1615 (IQR 617), control 1681, decoy 1092 (profile's class 2726); p 0.0089 (differs)
class login-form: n=40, median µs reference 2129 (IQR 1038), control 2098, decoy 1133 (profile's class 2785); p 0.0015 (differs)
class manager-html: n=40, median µs reference 2091 (IQR 898), control 2078, decoy 2135 (profile's class 3203); p 0.1083 (no difference)
class notfound: n=40, median µs reference 1725 (IQR 399), control 1714, decoy 1275 (profile's class 2934); p 0.0089 (differs)
class portal-home: n=40, median µs reference 1700 (IQR 717), control 1580, decoy 1254 (profile's class 3169); p 0.1083 (no difference)
class root: n=40, median µs reference 1703 (IQR 642), control 1870, decoy 1244 (profile's class 2501); p 0.0151 (differs)
class tls-forbidden: n=40, median µs reference 916 (IQR 361), control 947, decoy 498 (profile's class 2497); p 0.0000 (differs)
class tls-manager-html: n=40, median µs reference 1285 (IQR 309), control 1313, decoy 506 (profile's class 1809); p 0.0000 (differs)
```
