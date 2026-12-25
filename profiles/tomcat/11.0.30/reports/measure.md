# Fidelity gate of tomcat-11.0.30: **failed: bytes: 2512/2523 probes byte-identical after normalisation; replica answers 7986, misses 12; fingerprints: 4929/4935 probe fingerprints equal (http_server_headers, ja3s, jarm:https, tls_session, x509_shape; JA4S not computed; TCP/IP not compared); first difference: tomcat/a-tls-head-absent-portal-account-o; detectors: 19 hit(s) in ports, protocols, limits; 8 of 8 check(s) ran; 0 finding(s) also on the reference; generalisation: 24/50 held-out probes, which the compiler never saw, byte-identical after normalisation**

Measured 2026-12-24T19:58:15Z by rsh-lab 0.1.0.

| Check | Required | State | Reason |
|---|---|---|---|
| tools | yes | not measured | 0/0 tools with the same verdict (nmap: unstable on the reference; whatweb: not run; nuclei: not run) |
| bytes | yes | failed | 2512/2523 probes byte-identical after normalisation; replica answers 7986, misses 12 |
| fingerprints | yes | failed | 4929/4935 probe fingerprints equal (http_server_headers, ja3s, jarm:https, tls_session, x509_shape; JA4S not computed; TCP/IP not compared); first difference: tomcat/a-tls-head-absent-portal-account-o |
| detectors | yes | failed | 19 hit(s) in ports, protocols, limits; 8 of 8 check(s) ran; 0 finding(s) also on the reference |
| consistency | yes | passed | 3/3 relations between 2 services kept |
| timing | yes | not measured | refused: too noisy to judge: the floor of the decoy's path was 653 µs in the warm-up rounds, by which its answers were padded, and 1081 µs in the measured ones, more than 250 µs apart |
| generalisation | yes | failed | 24/50 held-out probes, which the compiler never saw, byte-identical after normalisation |

## tools

```text
measured 2026-12-24T20:20:54Z against tomcat-11.0.30/a
nmap: unstable on the reference
  two runs against the reference differ:
  --- reference
  +++ candidate
  @@ -7,4 +7,5 @@
     "scripts": {
      "http-favicon": "Apache Tomcat",
  +   "http-open-proxy": "Proxy might be redirecting requests",
      "http-title": "Apache Tomcat/11.0.30"
     },
  @@ -24,5 +25,6 @@
     "port": "8443",
     "scripts": {
  … 5 more line(s) in .lab/measure.json
whatweb: not run
  whatweb cand-gate-30093: the decoy handled no request while the tool ran against it: it was not reached
nuclei: not run
  nuclei cand-gate-30093: the decoy handled no request while the tool ran against it: it was not reached
```

## detectors

```text
measured 2026-12-24T20:20:54Z against tomcat-11.0.30/a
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
measured 2026-12-24T20:20:54Z against tomcat-11.0.30/a
too noisy to judge: the floor of the decoy's path was 653 µs in the warm-up rounds, by which its answers were padded, and 1081 µs in the measured ones, more than 250 µs apart
test: interleaved rounds of reference, reference again (control), decoy and a calibration request to the decoy (a fixed reply after a known delay) in random order, with a wait of 5 s for the first byte; the floor of the decoy's path, by which its answers are padded, is what the calibration requests of the warm-up rounds took over their delay; a round in which the decoy does not do what both sessions against the reference do (answer, end without an answer, send nothing) is a failure when the reference and the path lose nothing, or in clearly fewer rounds (Fisher's exact test, one-sided, level 0.05), and is refused otherwise; a round in which the reference differs from itself, or sends nothing where the decoy does something, refuses; two-sample Kolmogorov-Smirnov per route class (exact), Holm-Bonferroni over the classes and the van Elteren omnibus, family-wise level 0.05; at least 20 samples per class and arm. Refused when the path loses most calibration requests; when the floor the calibration requests of the measured rounds show is more than 250 µs from the one the answers were padded by; when more than 5 % of the answers of a class are due no later than that floor; when the control differs from the reference; when a shift of 1000 µs in one class alone, either way (less what the floor was off by, and seen through the path's noise), is found in fewer than 90 % of 200 random splits of the reference's samples at the strictest level of the family; when the two sets of the reference have medians more than 1000 µs apart (for a pass: in any class; for a failure: in every class it rests on); no pass when a decoy median is more than 1000 µs from the reference's; and no failure on times when the difference is gone with the decoy's times moved by up to 250 µs, against the reference's times or against them with the path's noise added
floor of the decoy's path: 653 µs in the warm-up rounds (answers padded by it), 1081 µs (IQR 3335) in the measured rounds, 0 calibration request(s) unanswered
class api: n=40, median µs reference 15325 (IQR 17698), control 14984, decoy 10669 (profile's class 9911); not tested
class forbidden: n=40, median µs reference 15765 (IQR 19603), control 11023, decoy 16138 (profile's class 13235); not tested
class icon: n=40, median µs reference 12324 (IQR 10869), control 13040, decoy 11957 (profile's class 12963); not tested; 1 of 40 answers due sooner than the floor, not padded
class login-form: n=40, median µs reference 20576 (IQR 16877), control 21459, decoy 30979 (profile's class 31655); not tested
class manager-html: n=40, median µs reference 18855 (IQR 15787), control 17601, decoy 17573 (profile's class 13635); not tested
class notfound: n=40, median µs reference 15142 (IQR 11496), control 15828, decoy 23763 (profile's class 23822); not tested
class portal-home: n=40, median µs reference 11020 (IQR 13613), control 16522, decoy 13590 (profile's class 11723); not tested
class root: n=40, median µs reference 12589 (IQR 12111), control 15430, decoy 21671 (profile's class 16066); not tested
class tls-forbidden: n=40, median µs reference 15347 (IQR 11524), control 17302, decoy 9394 (profile's class 5160); not tested; 1 of 40 answers due sooner than the floor, not padded
class tls-manager-html: n=40, median µs reference 16976 (IQR 19163), control 24069, decoy 16543 (profile's class 7539); not tested; 1 of 40 answers due sooner than the floor, not padded
```
