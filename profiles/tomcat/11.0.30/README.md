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
| `tomcat-11.0.30-A-immediate-20261224T164840Z-4b93` | `lab/corpus/tomcat`, 505 of 2523 probes, 5 repetitions | 2525 |
| `tomcat-11.0.30-A-immediate-20261224T170707Z-9cf7` | the next 505 | 2525 |
| `tomcat-11.0.30-A-immediate-20261224T173924Z-0739` | the next 505 | 2525 |
| `tomcat-11.0.30-A-immediate-20261224T181122Z-2bde` | the next 505 | 2525 |
| `tomcat-11.0.30-A-immediate-20261224T182717Z-ca70` | the last 503 | 2515 |
| `tomcat-11.0.30-A-immediate-20261224T020857Z-a220` | `lab/corpus/tomcat-holdout` (never compiled), 50 probes, 5 repetitions | 250 |

Manifests are in `reports/`; the raw bytes stay under `lab/out/` and are not in git. The compiled
set was captured in five parts (`--probe`), one after another against one reference instance,
because a single capture of the whole set stopped when the disk of the machine filled. Analysis
and compile take all five.

The held-out set was written before any compile or gate result and has not changed since. The
compiled set was extended four times after a measurement, each time followed by a new capture of
the whole set:

1. `limits.yaml` (limits, timeouts, other sites, other protocols), from detector findings.
2. The seven request lines of nmap's `http-open-proxy` script, from its tool verdict.
3. After an independent review of the profile the second led to: kept-alive and HTTP/1.0 forms asked
   of both ports, kept-alive forms of the scanner paths and of the query probes, conditional
   requests with a list or `*`, the attack requests with drawn names, 100 and 101 header lines, the
   waits for a timeout over TLS, and nmap's HTTP/1.0 requests inside TLS. They come from the
   review's requests and from sending each probe to the other port as well.
4. After a second review, which found kept-alive attack requests on 8080 answered with the timeout
   of 8443, queries answered with the miss page and JSP names of one length only: the ids of the
   TLS probes now start with `a-tls-` and the upload family's class is `html-upload`, so that the
   rules of both connectors get the `tls` condition; the flows of several requests are asked over
   TLS too; every resource is asked with a query (nine pages also by `POST`), as are five more
   pages of the manager applications; the upload form is asked with its CSRF query; `PUT` of JSP
   names of 1 to 12 characters; raw refused characters in a query; drawn missing names without an
   extension are 13 characters long instead of 8 (at 8 they took `/examples/` asked with a query).
   `sets_tomcat.py --check` now fails on a bundle with the first of these defects, on a drawn-name
   route that takes a real path and on a missing `PUT` length.

The held-out score was 23 of 50 in the first three measurements and is 24 of 50 since the third
extension. The one more is `index-query` (`GET /index.jsp?x=1`, kept alive), which passes because
of the kept-alive query forms added then. The held-out failures had been read when that extension
was written, so do not count it as a blind success: the blind score is 23. After the fourth
extension the same 26 probes fail as before it.

Capture, analysis, compile, gate and measurement used the `rsh-lab` release build of 14:41 UTC
that day. Reference and replica ran on a loaded shared machine (load about 10 to 40 on 4 cores).

## Measured

| Check | Result |
|---|---|
| Compile (`--partial`) | 2720 routes. Probes: exact 1549, parametric 598, class rule 359, connection policy 4, not compilable 8, skipped 5 (plain bytes to the TLS port). 92 class rules accepted; 26 proposals rejected (21 parametric, and the 5 class rules of the missing page) |
| Bytes, compiled set (3 repetitions) | **2512 of 2523** probes byte-identical after normalisation; 7986 answers, 12 misses |
| Generalisation (held-out set) | **24 of 50** (23 blind, see above) |
| Fingerprints | 4929 of 4935 probe fingerprints equal (Server headers, JA3S, JARM, TLS session, certificate shape; JA4S and TCP/IP not compared) |
| Consistency | passed, 3 of 3 relations between the two services |
| Tools | **not measured**: nmap gave two different verdicts on the reference itself (`http-open-proxy`); WhatWeb and nuclei did not reach the replica (see below) |
| Detectors | **19 hits**: ports 1, protocols 14, limits 4. Public honeypot detectors, versions, per-install values, two installations and authentication: clean |
| Timing | **not measured**: `measure` refused, the machine was too noisy |
| TLS persona | `check.json`: 39 fields differ (`profiles/tls/tomcat/11.0.30/source.yaml`) |

`reports/measure.md` is the last complete run. Timing was refused again: the machine was too loaded to judge it.

Work on this profile stopped here. The state after the fourth extension has not had an independent
review, and the gate fails: do not deploy it.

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
- **A raw special character in a query is not refused.** Tomcat answers 400 to a request-target
  holding a raw `"`, `<`, `>`, `[`, `]`, `{`, `}`, `|`, `^`, `` ` ``, `\` or `#`. The replica does
  so only for request lines that were captured (`/?a=<c>b` for each character, and a `${jndi:...}`
  query with one fixed host name on `/`, `/portal/` and `/manager/html`). Any other such request,
  `GET /portal/?id[]=1` or a Log4Shell lookup with another host name, gets the answer of the page
  without the query: 200, 401 or 403. The engine has the rule
  (`request_line_rules.target.except`); the compiler does not derive it.
- **Conditional requests are right in one form only.** With `Connection: close`, on
  `/favicon.ico`, `/tomcat.css`, `/portal/css/site.css` and `/portal/about.html`, an
  `If-Modified-Since` that was not captured as refused gets 304, also a date older than the file
  or a value that is no date, where Tomcat answers 200 (`2000-01-01` and `yesterday` are captured
  for the first and third file). A revalidation on a kept-alive connection, as a browser sends it,
  gets 200 with the whole file where Tomcat answers 304; so does any revalidation of another file.
  The compiler turns one captured value into "the header is present", and only the closing form
  was captured.
- **Error pages are in English only.** Tomcat writes them in the language of `Accept-Language`
  (on this reference fr, de, es, pt-BR, ru, ja, ko, zh-CN and cs differ from en); the replica
  always sends the English page.
- **A header name with a space, or a `Host` with `_`,** gets 400 from Tomcat and the page from the
  replica: neither form is captured.
- **HTTPS waits 20 s, not 60 s.** The bundle has one connection policy, the shortest wait captured.
  Over TLS the replica sends the reference's `Keep-Alive: timeout=60` and then closes after 20 s. It
  also gives up an unfinished request head, and a form body that never arrives, after 20 s, where
  the reference was still waiting after 30 to 40 s (a head: closed after 60 s).
- **Other forms nobody captured** get the miss page: any query on `/manager`, `/host-manager`,
  `/docs`, `/examples` and `/portal` (Tomcat's redirect writes the query into `Location`) and on
  `/portal/account/orders.jsp`; a `POST` with a query on a page outside the nine; `PUT` of a JSP
  name longer than 12 characters or under a directory (Tomcat: 405).
- **TLS 1.3 groups.** `EncryptedExtensions` of the replica always lists P-384, X25519 and P-256.
  The reference lists the groups the client offered, in the client's order. The TLS engine sends one
  fixed list (`profiles/tls/tomcat/11.0.30/source.yaml`).

### Compiled probes that differ (11)

- Four `head-…-portal-account-orders-jsp` probes, two on each port: the reference answers a `HEAD`
  of a FORM-protected page **with** the log-in page as a body. The compiler cannot express an answer
  with a body to a `HEAD` ("2 response messages for 1 requests"). The replica answers these `HEAD`s
  with the miss page.
- Four waits over TLS (`a-tls-partial-body`, `a-tls-keepalive-idle-open`,
  `a-tls-partial-request-line-open` and `a-tls-partial-headers-open`): the replica closes after
  20 s. `a-tls-partial-headers-close` is not compiled and `a-tls-keepalive-idle-close` closes too
  early in the same way, but both count as identical: the gate compares who closed the connection,
  not when.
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

- The welcome page's copyright year is a literal (`1999-2026`): the reference prints the current
  year.
- Only failed log-ins were captured (the corpus sends no right password): no credential, the
  manager's or the portal's, logs in to the replica.

## WhatWeb and nuclei by hand

Run with this bundle, from the repository root, against the reference's loopback ports and against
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
$R capture --corpus lab/corpus/tomcat --target $T --reps 5 --out lab/out/captures            # <main>, about 2 h
#   the published bundle: five such captures, each with `--probe <id>` for a fifth of the ids in
#   file order; give `analyze` all five directories and `compile` five `--captures`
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
    --report profiles/tomcat/11.0.30/reports/build.md                                        # about 65 min
lab/tools/fetch-tools.sh --no-wpscan
lab/down.sh tomcat-11.0.30 && lab/up.sh tomcat-11.0.30             # a fresh reference to measure against
$R measure --bundle profiles/tomcat/11.0.30/bundle --reference tomcat-11.0.30/a \
    --tls-persona profiles/tls/tomcat/11.0.30/persona.yaml --auth-path /manager/html \
    --report profiles/tomcat/11.0.30/reports/measure.md
lab/down.sh tomcat-11.0.30
```
