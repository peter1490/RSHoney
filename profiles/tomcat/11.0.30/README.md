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
| `tomcat-11.0.30-A-immediate-20261224T062646Z-475a` | `lab/corpus/tomcat`, 1357 probes, 5 repetitions | 6785 |
| `tomcat-11.0.30-A-immediate-20261224T020857Z-a220` | `lab/corpus/tomcat-holdout` (never compiled), 50 probes, 5 repetitions | 250 |

Manifests are in `reports/`; the raw bytes stay under `lab/out/` and are not in git.

The held-out set was written before any compile or gate result and has not changed since. The
compiled set was extended twice after a measurement, each time followed by a new capture of the
whole set: `limits.yaml` (limits, timeouts, other sites, other protocols) after the first, from
its detector findings, and the seven request lines of nmap's `http-open-proxy` script after the
second, from its tool verdict. Nothing was added because of a held-out result, and the held-out
score has been 23/50 each time. The first measurement: nmap different, 25 detector hits.

Builds of `rsh-lab` (it was being changed by other work that day): the held-out capture 01:26 UTC,
the last capture 05:14 UTC, TLS observation, analysis, compile, gate and measurement 06:26 UTC.
Reference and replica ran on a loaded shared machine (load about 9 to 27 on 4 cores).

## Measured

| Check | Result |
|---|---|
| Compile (`--partial`) | 1692 routes. Probes: exact 1148, class rule 134, parametric 62, connection policy 4, not compilable 4, skipped 5 (plain bytes to the TLS port). 22 class rules accepted, 26 proposals rejected |
| Bytes, compiled set (3 repetitions) | **1351 of 1357** probes byte-identical after normalisation; 4410 answers, 9 misses |
| Generalisation (held-out set) | **23 of 50** |
| Fingerprints | 2324 of 2329 probe fingerprints equal (Server headers, JA3S, JARM, TLS session, certificate shape; JA4S and TCP/IP not compared) |
| Consistency | passed, 1 of 1 relations between the two services |
| Tools | **incomplete**: nmap same verdict; WhatWeb and nuclei not run by `measure` (see below) |
| Detectors | **19 hits**: ports 1, protocols 14, limits 4. Public honeypot detectors, versions, per-install values, two installations and authentication: clean |
| Timing | **not measured**: `measure` refused, the machine was too noisy to see a 1000 µs shift |
| TLS persona | `check.json`: 39 fields differ (`profiles/tls/tomcat/11.0.30/source.yaml`) |

Limits the compiler derived from the captures: request line 7916 bytes, header line 7910 bytes,
98 header lines, 100 requests per connection, 20 s for a request head and for an idle
kept-alive connection.

## What fails and why

### Compiled probes that differ (6)

- `head-absent-…`, `head-close-…` and `tls-head-close-portal-account-orders-jsp`: the reference
  answers a `HEAD` of a FORM-protected page **with** the log-in page as a body (759 bytes on the
  plain port). The compiler cannot express an answer with a body to a `HEAD` ("2 response messages for 1
  requests"). The replica answers these `HEAD`s with the miss page.
- `tls-on-http` (a TLS ClientHello on the plain port): the reference answers 400 with a page
  that names the bytes; the compiler drops the probe and the replica stays silent.
- `tls-port-ehlo` and `tls-port-rtsp` (other protocols as plain bytes on the TLS port): the
  reference sends TLS alert `internal_error` in a TLS 1.2 record; the replica sends the same
  alert in a TLS 1.0 record to the first and Tomcat's "requires TLS" page to the second (`OPTIO`
  is among the persona's HTTP prefixes).

### Held-out probes that differ (27 of 50)

- **Paths nobody asked (15)**: twelve `missing-*`, `shellshock-root`, `portal-upper`,
  `tls-missing`. Tomcat's error page writes the requested path, HTML-escaped with `/` as
  `&#47;`. The compiler has no such echo: every class rule for the drawn missing names and every
  `/{p}` rule was rejected (`compile.md`), and an unknown path gets the miss page, which names
  `/index.html` whatever was asked (under `/manager`, the reference has a different page
  altogether: `missing-manager-deploy`). A scanner that reads the page sees this at once. This is
  the profile's largest defect.
- **Forms or paths nobody captured (10)**, answered with the miss page (404) instead of the
  reference's answer: `manager-path-parameter` (400), `manager-trailing-parameter` (302),
  `manager-jsessionid` (401), `portal-session-id` (200), `index-query` (200), `about-head-10`
  (200), `examples-session` (403), `login-http10` (200), `cve-put-jsp-space` (405),
  `delete-portal-page` (405).
- `tomcat-svg-range`: a `Range` request for a file captured without one gets the whole file (200
  for 206): request headers are not part of a route's forms.
- `tls-protected-http10`: a protected page over TLS with HTTP/1.0 (captured only in plain) gets
  the plain answer, so `Set-Cookie` lacks `Secure`.

### Tools

- nmap: same verdict. It differed until the script's own request lines were captured
  (`GET http://www.google.com HTTP/1.0`, without a final slash, and six more).
- WhatWeb and nuclei: `lab/tools/whatweb.sh` and `nuclei.sh` ask `http://<host>/` and
  `https://<host>/`, ports 80 and 443, where this reference (8080, 8443) does not listen.
  `measure` reports them as not run, so the tools check cannot pass for this product. (An earlier
  build of `measure` reported "same verdict" for both; those runs cannot have reached the
  reference.) Run **by hand** against the reference's
  loopback ports and a `serve-bundle` replica, with the wrapper's template set, both gave the
  same findings on both sides: WhatWeb `200 OK`, HTML5, title `Apache Tomcat/11.0.30`; nuclei the
  same 13 matches (`tomcat-detect` with 11.0.30, `apache-tomcat-exposed`, `favicon-detect`,
  `waf-detect`, four TLS templates). This is not part of the recorded gate.

### Detector hits (19)

- ports (1): the bundle's surfaces carry the lab's published ports 18300 and 18301, not 8080 and
  8443 (as in the other profiles of this repository).
- protocols (14, seven greetings on each port): SSH, SMTP, Redis, RTSP, TLS, RDP and noise get
  the miss page, some leaving the connection open, where Tomcat answers 400 and closes. Tomcat's
  400 page writes the offending bytes in its own notation
  (`[SSH-2.0-…0x0d0x0a...]`), which the compiler cannot express; the static "Invalid URI" page
  is only given to the request lines that were captured.
- limits (4): a 4096-byte target leaves the connection open (miss page); a target and a header of
  8100 bytes are refused (the limits are only bracketed between the 7900 bytes accepted and the
  8300 refused); an unfinished body is waited on for 60 s, where Tomcat answers 200 and closes
  after 20 s.

### Also

- The welcome page's copyright year is a literal (`1999-2026`): the reference prints the current
  year.
- Only failed log-ins were captured (the corpus sends no right password): no credential, the
  manager's or the portal's, logs in to the replica.

## Reproducing

```sh
lab/up.sh tomcat-11.0.30
# the binary of `cd crates/rsh-lab && cargo build --release` (its .cargo/config.toml names the target dir)
R=target/lanes/web/release/rsh-lab
T=lab/refs/tomcat-11.0.30/a/target.yaml
$R tls --addr 127.0.0.1:18301 --sni www.northwind-trading.example --name tomcat-11.0.30 \
    --lifetime-wait 400 --out profiles/tls/tomcat/11.0.30                                   # about 15 min
$R capture --corpus lab/corpus/tomcat --target $T --reps 5 --out lab/out/captures            # <main>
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
    --json profiles/tomcat/11.0.30/reports/build.json --report profiles/tomcat/11.0.30/reports/build.md
lab/tools/fetch-tools.sh --no-wpscan
$R measure --bundle profiles/tomcat/11.0.30/bundle --reference tomcat-11.0.30/a \
    --tls-persona profiles/tls/tomcat/11.0.30/persona.yaml --auth-path /manager/html \
    --report profiles/tomcat/11.0.30/reports/measure.md
lab/down.sh tomcat-11.0.30
```
