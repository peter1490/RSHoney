# Fidelity gate of phpmyadmin-5.2.3: **failed: bytes: 747/754 probes byte-identical after normalisation; replica answers 1798, misses 0; fingerprints: 1120/1126 probe fingerprints equal (http_server_headers, ja3s, jarm:https, tls_session, x509_shape; JA4S not computed; TCP/IP not compared); first difference: phpmyadmin/fail-bad-token http_server_hea; detectors: 20 hit(s) in ports, protocols, limits; 7 of 8 check(s) ran; 5 finding(s) also on the reference; generalisation: 12/38 held-out probes, which the compiler never saw, byte-identical after normalisation**

Measured 2026-12-24T13:06:15Z by rsh-lab 0.1.0.

| Check | Required | State | Reason |
|---|---|---|---|
| tools | yes | passed | 3/3 tools with the same verdict (nmap: same verdict; whatweb: same verdict; nuclei: same verdict) |
| bytes | yes | failed | 747/754 probes byte-identical after normalisation; replica answers 1798, misses 0 |
| fingerprints | yes | failed | 1120/1126 probe fingerprints equal (http_server_headers, ja3s, jarm:https, tls_session, x509_shape; JA4S not computed; TCP/IP not compared); first difference: phpmyadmin/fail-bad-token http_server_hea |
| detectors | yes | failed | 20 hit(s) in ports, protocols, limits; 7 of 8 check(s) ran; 5 finding(s) also on the reference |
| consistency | yes | passed | 8/8 relations between 2 services kept |
| timing | yes | not measured | refused: too noisy to judge: a shift of 1000 µs in login alone would go unseen: the test finds a decoy that much faster in 9 % of splits of the reference's own samples (90 % needed) |
| generalisation | yes | failed | 12/38 held-out probes, which the compiler never saw, byte-identical after normalisation |

## tools

```text
measured 2026-12-24T13:15:33Z against phpmyadmin-5.2.3/a
nmap: same verdict
whatweb: same verdict
nuclei: same verdict
```

## detectors

```text
measured 2026-12-24T13:15:33Z against phpmyadmin-5.2.3/a
public-detectors: clean — nuclei's honeypot templates and UnaPibaGeek/honeypots-detection, against the reference and the decoy
  on the reference too (not counted): dionaea-mongodb-honeypot-detection over tcp
ports: HIT — the ports of the bundle's surfaces against the reference's ports
  hit: the bundle's surfaces declare port(s) 18310, 18311, which the product does not offer (it offers 80, 443)
protocols: HIT — the reply class of greetings of other protocols on every port, and HTTP/2 after ALPN
  hit: http, SSH banner: reference HTTP 400, closed; decoy no bytes, left open
  hit: http, SMTP EHLO: reference HTTP 400, closed; decoy HTTP 404, left open
  hit: http, FTP USER: reference HTTP 400, closed; decoy HTTP 404, left open
  hit: http, Redis PING: reference HTTP 400, closed; decoy no bytes, left open
  hit: http, RTSP OPTIONS: reference HTTP 400, closed; decoy HTTP 404, left open
  hit: http, HTTP/2 preface: reference HTTP 400, closed; decoy HTTP 404, left open
  hit: http, binary noise: reference HTTP 400, closed; decoy HTTP 404, left open
  hit: https, SSH banner: reference HTTP 400, closed; decoy no bytes, left open
  hit: https, SMTP EHLO: reference HTTP 400, closed; decoy HTTP 404, left open
  hit: https, FTP USER: reference HTTP 400, closed; decoy HTTP 404, left open
  hit: https, Redis PING: reference HTTP 400, closed; decoy no bytes, left open
  hit: https, RTSP OPTIONS: reference HTTP 400, closed; decoy HTTP 404, left open
  hit: https, HTTP/2 preface: reference HTTP 400, closed; decoy HTTP 404, left open
  hit: https, binary noise: reference HTTP 400, closed; decoy HTTP 404, left open
versions: clean — for each decoy: Server headers and error pages against the bundle's version; Date, Last-Modified and ETag of the front page, the pages it links to and errors; validity and names of the certificate
  on the reference too (not counted): first decoy: Server header says apache/2.4.72, the bundle says version 5.2.3
  on the reference too (not counted): first decoy: body says apache/2.4.72, the bundle says version 5.2.3
  on the reference too (not counted): second decoy: Server header says apache/2.4.72, the bundle says version 5.2.3
  on the reference too (not counted): second decoy: body says apache/2.4.72, the bundle says version 5.2.3
per-install: clean — for each decoy: certificate and serial, private keys and certificates in the bundle's files, cookies
shared: clean — certificates, statuses, headers and bodies of two decoys against two references, whole and value by value
authentication: not applicable — 12 wrong HTTP Basic passwords on each protected path
  not applicable: the bundle extracts no credential and no protected path was named
limits: HIT — long targets and headers, many headers, a huge body, 1100 pipelined requests, 200 idle connections, stalled requests and idle keep-alive connections
  hit: request target of 4096 bytes: reference HTTP 403, closed; decoy HTTP 404, closed
  hit: request target of 8100 bytes: reference HTTP 403, closed; decoy HTTP 404, closed
  hit: header value of 8100 bytes: reference HTTP 200, closed; decoy HTTP 400, closed
  hit: a declared body of 10^12 bytes: reference HTTP 200, closed; decoy no bytes, left open
  hit: a body never finished: reference HTTP 200, closed after 10 s; decoy no answer, closed after 60 s
not automated (docs/03 §12):
  hosting network, reverse DNS and neighbouring addresses plausible for the persona
  how public search engines tag a deployed decoy
  no more vulnerable than a real host of that patch level (covered only as far as the tool verdicts report vulnerabilities)
```

## timing

```text
measured 2026-12-24T13:15:33Z against phpmyadmin-5.2.3/a
too noisy to judge: a shift of 1000 µs in login alone would go unseen: the test finds a decoy that much faster in 9 % of splits of the reference's own samples (90 % needed)
test: interleaved rounds of reference, reference again (control) and decoy in random order, with a wait of 5 s for the first byte; a round in which the decoy does not do what both sessions against the reference do (answer, end without an answer, send nothing) is a failure when the reference never differs from itself or differs in clearly fewer rounds (Fisher's exact test, one-sided, level 0.05), and is refused otherwise; a round in which the reference differs from itself, or sends nothing where the decoy does something, refuses; two-sample Kolmogorov-Smirnov per route class (exact), Holm-Bonferroni over the classes and the van Elteren omnibus, family-wise level 0.05; at least 20 samples per class and arm. Refused when the control differs from the reference; when a shift of 1000 µs in one class alone, either way, is found in fewer than 90 % of 200 random splits of the reference's samples at the strictest level of the family; when the two sets of the reference have medians more than 1000 µs apart (for a pass: in any class; for a failure: in every class it rests on); and no pass when a decoy median is more than 1000 µs from the reference's; and refused when the floor of the decoy's path, by which its answers are padded, differs before and after the rounds by more than half that shift
class asset: n=40, median µs reference 1593 (IQR 1145), control 2027, decoy 3164 (profile's class 2538); p 0.0003 (differs)
class asset-gzip: n=40, median µs reference 3328 (IQR 1968), control 3650, decoy 5948 (profile's class 4447); p 0.0003 (differs)
class doc: n=40, median µs reference 1383 (IQR 869), control 1157, decoy 3208 (profile's class 2139); p 0.0000 (differs)
class doc-gzip: n=40, median µs reference 1809 (IQR 903), control 1895, decoy 4113 (profile's class 2633); p 0.0025 (differs)
class file: n=40, median µs reference 1390 (IQR 794), control 1562, decoy 3420 (profile's class 2371); p 0.0003 (differs)
class forbidden: n=40, median µs reference 1236 (IQR 832), control 1229, decoy 4319 (profile's class 3519); p 0.0001 (differs)
class hostile: n=40, median µs reference 1656 (IQR 6481), control 2012, decoy 5768 (profile's class 3780); p 0.0143 (differs)
class login: n=40, median µs reference 8882 (IQR 3301), control 9169, decoy 13854 (profile's class 15454); p 0.0000 (differs)
class notfound: n=40, median µs reference 1199 (IQR 697), control 1159, decoy 3957 (profile's class 3404); p 0.0000 (differs)
class redirect: n=40, median µs reference 1091 (IQR 580), control 1229, decoy 4758 (profile's class 3618); p 0.0000 (differs)
```
