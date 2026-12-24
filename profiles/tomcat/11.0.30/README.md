# Profile tomcat-11.0.30

Web profile of Apache Tomcat 11.0.30, compiled by `rsh-lab` from captures of the lab reference
[`lab/refs/tomcat-11.0.30`](../../../lab/refs/tomcat-11.0.30/README.md) (official image
`tomcat:11.0.30-jre21-temurin-noble@sha256:43015c01cf2689d32821d53287b88838212d7f0c15f6c504a8090a6e77247fd6`),
HTTP on 8080 and HTTPS through the JSSE connector. TLS persona:
[`profiles/tls/tomcat/11.0.30`](../../tls/tomcat/11.0.30). Nothing here is written by hand except
`compiler.yaml` and this file. Layout: [`profiles/README.md`](../../README.md).

**The release gate fails.** The numbers below are those of `reports/build.md` and
`reports/measure.md`, 2026-12-24 UTC.

## Captures

| Capture | Set | Runs |
|---|---|---|
| `tomcat-11.0.30-A-immediate-20261224T111239Z-a998` | `lab/corpus/tomcat`, 1839 probes, 5 repetitions | 9195 |
| `tomcat-11.0.30-A-immediate-20261224T020857Z-a220` | `lab/corpus/tomcat-holdout` (never compiled), 50 probes, 5 repetitions | 250 |

Manifests are in `reports/`; the raw bytes stay under `lab/out/` and are not in git.

The held-out set was written before any compile or gate result and has not changed since. The
compiled set was extended three times after a measurement, each time followed by a new capture of
the whole set:

1. `limits.yaml` (limits, timeouts, other sites, other protocols), from detector findings.
2. The seven request lines of nmap's `http-open-proxy` script, from its tool verdict.
3. After an independent review of the profile the second led to: kept-alive and HTTP/1.0 forms asked
   of both ports, kept-alive forms of the scanner paths and of the query probes, conditional
   requests with a list or `*`, the attack requests with drawn names, 100 and 101 header lines, the
   waits for a timeout over TLS, and nmap's HTTP/1.0 requests inside TLS. They come from the
   review's requests and from sending each probe to the other port as well.

The held-out score was 23 of 50 in the first three measurements and is **24 of 50** now. The one
more is `index-query` (`GET /index.jsp?x=1`, kept alive), which passes because of the kept-alive
query forms of the third extension. The held-out failures had been read when that extension was
written, so do not count it as a blind success: the blind score is 23.

`rsh-lab` was being changed by other work that day: analysis with its build of 11:57 UTC, compile,
gate and measurement with that of 12:48 UTC. Reference and replica ran on a loaded shared machine
(load about 3 to 31 on 4 cores).

## Measured

| Check | Result |
|---|---|
| Compile (`--partial`) | 2336 routes. Probes: exact 1515, class rule 171, parametric 136, connection policy 4, not compilable 8, skipped 5 (plain bytes to the TLS port). 37 class rules accepted, 42 proposals rejected |
| Bytes, compiled set (3 repetitions) | **1828 of 1839** probes byte-identical after normalisation; 5856 answers, 12 misses |
| Generalisation (held-out set) | **24 of 50** (23 blind, see above) |
| Fingerprints | 3715 of 3721 probe fingerprints equal (Server headers, JA3S, JARM, TLS session, certificate shape; JA4S and TCP/IP not compared) |
| Consistency | passed, 3 of 3 relations between the two services |
| Tools | **incomplete**: nmap same verdict; WhatWeb and nuclei not run by `measure` (see below) |
| Detectors | **19 hits**: ports 1, protocols 14, limits 4. Public honeypot detectors, versions, per-install values, two installations and authentication: clean |
| Timing | **not measured**: `measure` refused, the machine was too noisy |
| TLS persona | `check.json`: 39 fields differ (`profiles/tls/tomcat/11.0.30/source.yaml`) |

`measure` was run twice with the same bundle routes. The first run found nmap unstable on the
reference itself (`http-open-proxy` printed a line in one of two runs against it); the second, which
is `reports/measure.md`, did not. Timing was refused both times. In both, the replica answered the
two TLS route classes sooner than the reference (medians 0.5 to 0.6 ms against 0.9 to 3.7 ms),
without a verdict.

Limits the compiler derived from the captures:

- request line 7916 bytes and header line 7910 bytes: the largest accepted; the smallest refused
  were 400 bytes longer, so the product's own limits lie somewhere in between;
- 100 header lines (100 accepted, 101 refused, both captured);
- 100 requests per connection;
- 20 s for a request head and for an idle kept-alive connection, **on both ports**. The reference
  has 20 s on 8080 and 60 s on 8443; see the first list below.

## What fails and why

### Defects any client can see

- **Unknown paths.** Tomcat's error page writes the requested path, HTML-escaped with `/` as
  `&#47;`. The compiler has no such echo: every class rule for the drawn missing names was rejected
  (`compile.md`), and an unknown path gets the miss page, which names `/index.html` whatever was
  asked (under `/manager` the reference has another page altogether). A scanner that reads the page
  sees this at once. This is the profile's largest defect.
- **The miss page ignores the connection form of the request.** It is one captured answer, to a
  `GET` without a `Connection` header. It never says `Connection: close` and never closes, also when
  the request said `Connection: close` or was HTTP/1.0, and it sends no `Connection: keep-alive` and
  `Keep-Alive:` lines when those were asked for. The reference does all of that. The compiler takes
  one probe for the miss page (`miss.answer`).
- **HTTPS waits 20 s, not 60 s.** The bundle has one connection policy, the shortest wait captured.
  Over TLS the replica sends the reference's `Keep-Alive: timeout=60` and then closes after 20 s. It
  also gives up an unfinished request head, and a form body that never arrives, after 20 s, where
  the reference was still waiting after 30 to 40 s (a head: closed after 60 s).
- **TLS 1.3 groups.** `EncryptedExtensions` of the replica always lists P-384, X25519 and P-256.
  The reference lists the groups the client offered, in the client's order. The TLS engine sends one
  fixed list (`profiles/tls/tomcat/11.0.30/source.yaml`).

### Compiled probes that differ (12)

- Four `head-…-portal-account-orders-jsp` probes, two on each port: the reference answers a `HEAD`
  of a FORM-protected page **with** the log-in page as a body. The compiler cannot express an answer
  with a body to a `HEAD` ("2 response messages for 1 requests"). The replica answers these `HEAD`s
  with the miss page.
- Five waits over TLS (`tls-partial-body`, `tls-keepalive-idle-open`,
  `tls-partial-request-line-open`, `tls-partial-headers-open` and `-close`): the replica closes
  after 20 s.
- `tls-on-http` (a TLS ClientHello on the plain port): the reference answers 400 with a page that
  names the bytes; the compiler drops the probe and the replica stays silent.
- `tls-port-ehlo` and `tls-port-rtsp` (other protocols as plain bytes on the TLS port): the
  reference sends TLS alert `internal_error` in a TLS 1.2 record; the replica sends the same alert
  in a TLS 1.0 record to the first and Tomcat's "requires TLS" page to the second (`OPTIO` is among
  the persona's HTTP prefixes).

### Held-out probes that differ (26 of 50)

- **Paths nobody asked (15):** twelve `missing-*`, `shellshock-root`, `portal-upper`,
  `tls-missing`. The miss page, as above.
- **Forms or paths nobody captured (9),** answered with the miss page (404) instead of the
  reference's answer: `manager-path-parameter` (400), `manager-trailing-parameter` (302),
  `manager-jsessionid` (401), `portal-session-id` (200), `about-head-10` (200),
  `examples-session` (403), `login-http10` (200), `cve-put-jsp-space` (405), `delete-portal-page`
  (405).
- `tomcat-svg-range`: a `Range` request for a file captured without one gets the whole file (200
  for 206): request headers are not part of a route's forms.
- `tls-protected-http10`: a protected page over TLS with HTTP/1.0 gets the plain answer, so
  `Set-Cookie` lacks `Secure`. The form is captured on the plain port only, because the TLS one is
  held out.

### Tools

- nmap: same verdict.
- WhatWeb and nuclei: `lab/tools/whatweb.sh` and `nuclei.sh` ask `http://<host>/` and
  `https://<host>/`, ports 80 and 443, where this reference (8080, 8443) does not listen. `measure`
  reports them as not run, so the tools check cannot pass for this product. They were run by hand
  instead (next section); that is not part of the recorded gate.

### Detector hits (19)

- ports (1): the bundle's surfaces carry the lab's published ports 18300 and 18301, not 8080 and
  8443 (as in the other profiles of this repository).
- protocols (14, seven greetings on each port): SSH, SMTP, Redis, RTSP, TLS, RDP and noise get the
  miss page, some leaving the connection open, where Tomcat answers 400 and closes. Tomcat's 400
  page writes the offending bytes in its own notation (`[SSH-2.0-…0x0d0x0a...]`), which the
  compiler cannot express; the static "Invalid URI" page is only given to the request lines that
  were captured.
- limits (4): a 4096-byte target leaves the connection open (miss page); a target and a header of
  8100 bytes are refused (the brackets above); an unfinished body is waited on for 60 s, where
  Tomcat answers 200 and closes after 20 s.

### Also

- `If-Modified-Since` with a date later than the file's gets 200 where Tomcat answers 304: only the
  captured dates are compiled.
- The welcome page's copyright year is a literal (`1999-2026`): the reference prints the current
  year.
- Only failed log-ins were captured (the corpus sends no right password): no credential, the
  manager's or the portal's, logs in to the replica.

## WhatWeb and nuclei by hand

Run after the capture, from the repository root, against the reference's loopback ports and against
`rsh-lab serve-bundle --bundle profiles/tomcat/11.0.30/bundle --tls-persona
profiles/tls/tomcat/11.0.30/persona.yaml`:

```sh
# P and S: 18300 and 18301 for the reference; for a replica, the two ports serve-bundle prints
H=www.northwind-trading.example
I=rshlab/webtools:whatweb0.6.4-nuclei3.11.1          # built by lab/tools/fetch-tools.sh
docker run --rm --network host --add-host $H:127.0.0.1 --ulimit core=1:1 $I \
    whatweb -a 3 --color=never --no-errors http://$H:$P/ https://$H:$S/
docker run --rm --network host --add-host $H:127.0.0.1 --ulimit core=1:1 \
    -v "$PWD/lab/out/cache/tools/nuclei-templates-10.5.4:/templates:ro" $I \
    nuclei -duc -ni -nc -no-mhe -rl 50 -c 10 -timeout 10 -retries 1 -silent -jsonl \
    -t /templates/http/technologies -t /templates/http/exposed-panels -t /templates/ssl \
    -t /templates/http/honeypot -t /templates/network/honeypot \
    -u http://$H:$P/ -u https://$H:$S/
```

Both gave the same findings on both sides once the port numbers were set aside. WhatWeb, ports
written as `HTTP` and `HTTPS`:

```
http://www.northwind-trading.example:HTTP/ [200 OK] Country[RESERVED][ZZ], HTML5, IP[127.0.0.1], Title[Apache Tomcat/11.0.30]
https://www.northwind-trading.example:HTTPS/ [200 OK] Country[RESERVED][ZZ], HTML5, IP[127.0.0.1], Title[Apache Tomcat/11.0.30]
```

nuclei, 13 findings on each side, compared as template, matcher, port, path and extracted values:

| Finding | Where |
|---|---|
| `tomcat-detect` 11.0.30 | `/`, both ports |
| `apache-tomcat-exposed` | `/manager/status`, both ports |
| `favicon-detect` apache-tomcat (-297069493) | `/favicon.ico`, both ports |
| `waf-detect` apachegeneric | `/`, both ports |
| `tls-version` tls12, `tls-version` tls13, `self-signed-ssl`, `ssl-dns-names`, `ssl-issuer` (Northwind Trading Ltd) | TLS port |

## Reproducing

```sh
python3 -I lab/tools/corpus/sets_tomcat.py --check                 # the compiled and held-out sets
lab/up.sh tomcat-11.0.30
# the binary of `cd crates/rsh-lab && cargo build --release` (its .cargo/config.toml names the target dir)
R=target/lanes/web/release/rsh-lab
T=lab/refs/tomcat-11.0.30/a/target.yaml
$R tls --addr 127.0.0.1:18301 --sni www.northwind-trading.example --name tomcat-11.0.30 \
    --lifetime-wait 400 --out profiles/tls/tomcat/11.0.30                                   # about 15 min
$R capture --corpus lab/corpus/tomcat --target $T --reps 5 --out lab/out/captures            # <main>, about 85 min
$R capture --corpus lab/corpus/tomcat-holdout --target $T --reps 5 --out lab/out/captures    # <holdout>
$R analyze lab/out/captures/<main> --out lab/out/work/tomcat/tomcat.json \
    --report profiles/tomcat/11.0.30/reports/analysis-tomcat.md
$R compile --analysis lab/out/work/tomcat/tomcat.json --captures lab/out/captures/<main> \
    --config profiles/tomcat/11.0.30/compiler.yaml --partial \
    --out profiles/tomcat/11.0.30/bundle --report profiles/tomcat/11.0.30/reports/compile.md
$R build --bundle profiles/tomcat/11.0.30/bundle --corpus lab/corpus/tomcat \
    --corpus lab/corpus/tomcat-holdout --reps 3 \
    --tls-persona profiles/tls/tomcat/11.0.30/persona.yaml \
    --held-out lab/out/captures/<holdout> --captures-out lab/out/replica-tomcat \
    --json profiles/tomcat/11.0.30/reports/build.json \
    --report profiles/tomcat/11.0.30/reports/build.md                                        # about 55 min
lab/tools/fetch-tools.sh --no-wpscan
lab/down.sh tomcat-11.0.30 && lab/up.sh tomcat-11.0.30             # a fresh reference to measure against
$R measure --bundle profiles/tomcat/11.0.30/bundle --reference tomcat-11.0.30/a \
    --tls-persona profiles/tls/tomcat/11.0.30/persona.yaml --auth-path /manager/html \
    --report profiles/tomcat/11.0.30/reports/measure.md
lab/down.sh tomcat-11.0.30
```
