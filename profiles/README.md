# Compiled product profiles

Each directory `profiles/<product>/<version>/` holds a profile bundle compiled by `rsh-lab`
from captures of a real reference instance (a pinned container image run by `lab/up.sh`),
together with everything needed to judge it: the compiler configuration, the reports of every
lab run, and the gate result. Nothing in a bundle or a report is written by hand;
`compiler.yaml` and the README files are.

`h2/`, `tls/` and `tcpip/` hold protocol personas, not bundles ([`h2/README.md`](h2/README.md),
"TLS behaviour" below, [`tcpip/README.md`](tcpip/README.md)).

[`phpmyadmin/5.2.3`](phpmyadmin/5.2.3/README.md) and [`tomcat/11.0.30`](tomcat/11.0.30/README.md)
are unfinished work, **not for deployment**: their gates fail, and work on them stopped before
their reviews were closed.
Each has its own README with its numbers; the tables below do not cover them.

## What a profile directory contains

| path | what |
|---|---|
| `compiler.yaml` | compiler configuration (`rsh-lab compile --config`, crates/rsh-lab/FORMATS.md §6): product identity the target definition lacks, the TLS persona and the miss rule. Written by hand |
| `bundle/` | the compiled `rsh-profile/1` bundle, as written by `rsh-lab compile` and then by `rsh-lab build`: `profile.yaml` (with `fidelity_gate.measured`), `routes/`, `flows/`, `interim/`, `blobs/`, `manifest.yaml` (SHA-256 of every file), `coverage.yaml` |
| `bundle/.lab/` | compiler sidecar: `provenance.json` (where every response byte comes from: literal, generator, fact, computed), `compile.json`, `coverage.json`, `sources.json` (analyses, captures and configuration used, paths relative to the checkout root), `persona-illustrative.yaml` (the replay persona) |
| `reports/capture-<id>.manifest.json` | manifest of each reference capture: target definition, corpus set, version and SHA-256, repetitions. The held-out capture is one of them |
| `reports/analysis-<set>.md` | variability analysis of each compiled set: every varying byte and its class |
| `reports/compile.md` | compile report: routes, tiers, generalisation proposals with their hold-out results, dropped probes |
| `reports/build.md`, `reports/build.json` | build gate: the bundle served by the production runtime (`rsh-profile`) behind the production engine (`rsh-http`), TLS by `rsh-tls`, on loopback; the corpus replayed; each check, each failing probe with its first differing byte |

Raw captures (request and response bytes of every run) are not in git: they stay under
`lab/out/` (git-ignored). `sources.json` names them by path relative to the checkout root;
they can be retaken with the commands below.

## How a profile is produced

From the checkout root, with `rsh-lab` built in release mode
(`cd crates/rsh-lab && cargo build --release`; binary `target/<dir>/release/rsh-lab`):

```sh
# 1. Reference up (pinned digests, loopback ports, internal networks), capture each set, down.
lab/up.sh nginx-1.30.9
for set in http-core http-class http-forms http-forms-tls http-state http-malformed http-known http-holdout; do
  rsh-lab capture --corpus lab/corpus/$set --target lab/refs/nginx-1.30.9/a/target.yaml \
          --reps 5 --out lab/out/captures
done
lab/down.sh nginx-1.30.9

# 2. Analyse each set that is compiled (every varying byte must be classified).
rsh-lab analyze lab/out/captures/<capture-id> --out lab/out/work/<name>/<set>.json \
        --report profiles/nginx/1.30.9/reports/analysis-<set>.md

# 3. Compile. Strict: a probe that cannot be compiled fails the compile.
rsh-lab compile --analysis <set>.json ... --captures <capture> ... \
        --config profiles/nginx/1.30.9/compiler.yaml --out profiles/nginx/1.30.9/bundle \
        --report profiles/nginx/1.30.9/reports/compile.md

# 4. Build gate: serve the bundle, replay the corpus and the held-out capture, record the result.
rsh-lab build --bundle profiles/nginx/1.30.9/bundle --corpus lab/corpus --reps 3 \
        --tls-persona profiles/tls/nginx/1.30.9/persona.yaml \
        --held-out lab/out/captures/<holdout-capture-id> --captures-out lab/out/replica-1309 \
        --json profiles/nginx/1.30.9/reports/build.json \
        --report profiles/nginx/1.30.9/reports/build.md
```

`build` exits 3 when the gate fails. All the bundles here do (see "Recorded measurements").
The commands must run from the checkout root: `sources.json` records paths relative to it.

| profile | compiled sets | held out | notes |
|---|---|---|---|
| nginx 1.30.9 | `http-core`, `http-class`, `http-forms`, `http-forms-tls`, `http-state`, `http-malformed`, `http-known` | `http-holdout` | no probe dropped; gate with 2 repetitions |
| nginx 1.28.3 | the first six | `http-holdout` | strict; `http-malformed` captured 3 times, not 5; gate with 2 repetitions |
| Apache httpd 2.4.72 | the same seven as nginx 1.30.9 | `http-holdout` | `--partial`, 6 probes dropped; `http-malformed` captured 3 times; gate with 2 repetitions |
| WordPress 7.2.0 | `wordpress`, `wordpress-forms`, `wordpress-forms-tls` | `wordpress-holdout` | `--partial`, 3 probes dropped; gate with 1 repetition |

A profile holds only what its sets ask. `http-forms`, `http-state` and `http-malformed` are
static-server sets, so WordPress has its own forms set. The forms sets are asked in clear and
over HTTPS (`http-forms-tls`, `wordpress-forms-tls`): an answer that names its own scheme stays
on the surface it was captured on. A held-out set is never compiled: `compile` refuses its
captures, and `build` refuses a held-out capture of another product or version.

nginx 1.28.3 has no `http-known` captures. Its configuration differs from the 1.30.9 one in
the identity only.

### Which compiler made which bundle

| bundle | compiler |
|---|---|
| nginx 1.30.9, nginx 1.28.3, Apache httpd 2.4.72 | `crates/rsh-lab` of 2026-12-23: compiled and measured by one binary |
| WordPress 7.2.0 | measured with the build before the last change of the compiler of that day; compiled again with it, its routes are the same |

`crates/rsh-lab` has changed since, and these bundles were not compiled or gated again.

## Recorded measurements

`build` writes what it measured into `bundle/profile.yaml` (`fidelity_gate.measured`,
rsh-profile FORMAT.md §3), bound to the SHA-256 of the content. Every bundle here carries it.
`rsh-lab verdict --bundle <dir>` reads it back.

**The results below are those of 2026-12-23, with the TLS personas observed on 2026-12-22**
(their SHA-256 is in each bundle's `fidelity_gate.measured.tls_personas`). The personas in
`tls/` were taken again on 2026-12-24 and the gate was not run with them. A farm says so
when the TLS persona it serves is not the document a bundle's gate was measured with (a
warning, or a refusal where the gate is required).

**Every release gate fails.** A farm that requires the gate still refuses these bundles.

- `tools` and `detectors`: not measured. `build` runs neither.
- `timing`: not measured. No timing test was run for these bundles (they were built on a
  shared machine, without `--timing`).
- `generalisation`: failed. Some held-out requests are answered differently.
- `fingerprints`: failed where JARM differs (see the table).

Lab variant A, 5 reference runs per probe (3 where noted above). Replica repetitions: 2 for
nginx and Apache, 1 for WordPress (the rebuilds had a deadline).

| profile | image | routes | bytes | fingerprints | consistency | held out | verdict |
|---|---|---|---|---|---|---|---|
| [`nginx/1.30.9`](nginx/1.30.9/reports/build.md) | `nginx:1.30.9-alpine@sha256:83cc137b…` | 680 | 1796/1796 | failed: 3350/3352 (JARM) | 6/6 | 35/53 | failed |
| [`nginx/1.28.3`](nginx/1.28.3/reports/build.md) | `nginx:1.28.3-alpine@sha256:a8b39bd9…` | 607 | 1590/1590 | failed: 3144/3146 (JARM) | 6/6 | 34/53 | failed |
| [`apache-httpd/2.4.72`](apache-httpd/2.4.72/reports/build.md) | `httpd:2.4.72-alpine@sha256:d56f7c9e…` | 813 | 1791/1796 | failed: 3313/3319 (JARM, dropped probes) | 6/6 | 26/53 | failed |
| [`wordpress/7.2.0`](wordpress/7.2.0/reports/build.md) | local build of `lab/refs/_shared/wordpress` (Apache 2.4.71, PHP 8.4.28), core archive sha256 `acacf7a3…` | 1823 | 3158/3160 | failed: 8224/8227 (JARM, dropped probes) | 6/6 | 7/18 | failed |

Probes by set: nginx and Apache 176 (`http-core`), 233 (`http-class`), 505 (`http-forms`),
505 (`http-forms-tls`), 22 (`http-state`), 149 (`http-malformed`), 206 (`http-known`: not
nginx 1.28.3), 53 held out; WordPress
242 (`wordpress`), 1459 (`wordpress-forms`), 1459 (`wordpress-forms-tls`), 18 held out. TLS probes are replayed with the rest.

### What fails, and why

- **JARM, as measured then.** One of JARM's ten hellos (TLS 1.3, middle-out order) offers a
  key share for a group it does not list, which the references answered in a way `rsh-tls`
  did not. The personas in `tls/` now answer JARM as recorded: no `check.json` lists a JARM
  difference. The gate results above were not repeated.
- **Held-out requests, nginx** (1.30.9: 18 of 53; 1.28.3: 19): HTTP/1.0 (4), another method
  on a known path (3; 4 with `OPTIONS` on 1.28.3), a directory without its final slash (4), a
  path written another way (4), `Expect` on another request (2), an IP `Host` (1). The replica
  answers all of them 404. The real server does not.
- **Held-out requests, Apache** (27 of 53): the kinds of nginx 1.28.3, 2 paths with a malformed
  percent escape, and 6 missing paths. On 4 of the 6 the replica closes the connection where
  Apache keeps it open; on 2, asked with an IP `Host`, the length differs by 3 bytes.
- **Bytes, Apache**: 5 of 1796, among the dropped probes below and `tls-idle`.
- **Held-out requests, WordPress** (11 of 18): resources or forms never captured (a logo, a
  directory without its slash, an IP `Host`, HTTP/1.0 `HEAD` of the readme, `GET /xmlrpc.php`
  with keep-alive, a login with a return address, missing paths that WordPress redirects). The
  replica answers 404 to 9 of them. On 2 it closes a connection that the reference keeps open.
- **Bytes, WordPress**: 2 of 3160, both among the dropped probes.

### Probes dropped from a bundle

| profile | probes | why |
|---|---|---|
| Apache | `partial-request-line`, `partial-headers`, `slowloris-25s` | Apache's header timeout depends on the data rate; no capture determines the rule |
| Apache | `post-expect-100` | Apache sends no `100 Continue` when the body is already there; the engine always does |
| Apache | `cl-long-wait`, `slow-body` | the answer (408) comes when Apache's 20 s body timer expires; the engine has no such answer |
| WordPress | `login-fail-admin`, `login-fail-administrator` | the page repeats a user name that the probe writes as a fixed text: nothing tells the echo from the page's own words. Other names are covered by the drawn ones of `logins.yaml` |
| WordPress | `xmlrpc-unknown` | the answer repeats a part of the request body (the method name); no expression for that |

### WordPress: why this bundle replaced the one before it

Rebuilt on 2026-12-23 from the sets in the tree. On the 18 held-out requests it is **one worse**
than the bundle it replaced (7 against 8): it closes the connection after a `POST` without a
`Connection` header to a missing `.php` path, where the reference keeps it open. It was published
all the same, because the old one had faults that any visitor meets:

- it answered 404 for `/about/`, `/?author=1`, `/license.txt`, `/wp-json/wp/v2/users` and other
  resources to a client that keeps the connection or sends no `Connection` header, as browsers
  and `curl` do (asked over HTTPS with `curl`'s headers, 7 of 14 known paths);
- it answered a login by the length of its body: it could name a user the client never sent;
- it told an existing user "not registered", where WordPress says the password is wrong.

What is still wrong in this one, beside the held-out requests: an empty password sent without
`Connection: close` is answered as a wrong password; `/wp-content` without its final slash is a
404; `/wp-admin`, followed to the end, is a 404; `/xmlrpc.php` asked with keep-alive is a 404.
Unknown paths end in the captured 404 over HTTP and HTTPS (400 over HTTPS for HTTP/1.0 without
`Host`, as captured).

### Tool parity (not part of the gate)

**Measured on the bundles of the first pass and not run again.** The nginx bundle measured has
been replaced since, and so has the WordPress one.

The pinned wrappers in `lab/tools` were run against the reference and against the replica
served by `rsh-lab serve-bundle` behind `lab/candidate.sh`, and compared with `lab/tools/compare.py`.
`testssl` and `sslyze` are not pinned and were not run.

| tool | nginx 1.30.9 | WordPress 7.2.0 |
|---|---|---|
| nmap | `http-robots.txt` missing (below); certificate dates differ (own certificate) | `http-generator` missing on port 80 and `(Debian)` from the version on 443 (not traced to a request); certificate dates |
| whatweb | same | same |
| nuclei | same | 32 findings against 42: no `/wp-includes/` listing, RDF feed, `?author=1`, XML-RPC method list, `license.txt`, users over REST or author sitemap |
| wpscan | not run | same version, main theme, readme, upload listing, wp-cron, XML-RPC; 2 of 4 plugins, 6 of 9 users; no `robots.txt` finding, no theme version, 1 of 4 themes |

What is missing on WordPress is what the sets never ask: the profile answers captured
requests only.

nmap sends the IP address as `Host`. The bundle's routes are compiled for the host name, so
`GET /robots.txt` with an IP `Host` is a miss (404). The reference answers 200.

### Differences between nginx 1.28.3 and 1.30.9

| probe | 1.28.3 | 1.30.9 |
|---|---|---|
| `host-port-invalid` (`Host: <host>:abc`), `host-userinfo` (`Host: user@<host>`) | 200 OK | 400 Bad Request |
| `connect-external`, `connect-self` (`CONNECT`) | 400 Bad Request | 405 Not Allowed |
| `range-many` (many ranges) | 206 Partial Content, multipart | 200 OK, whole file |
| every answer | `Server: nginx/1.28.3` | `Server: nginx/1.30.9` |

### Apache httpd 2.4.65 (compiled earlier, not published)

`httpd:2.4.65-alpine@sha256:07b2fabb…`. Its bytes passed on `http-core` and `http-class` and
its timing gate failed, on captures taken under load. No bundle is published. `compiler.yaml`,
the analyses, the compile report and the failed `build.md` are kept. These reports date from
2026-12-17 and predate the recorded measurements.

## What the gate proves, and what it does not

Proved, for every probe of the compiled sets, TLS ones included:

- **Bytes**: the replica's answers equal the reference's after the analysis' normalisation:
  status line, header names, order, casing and values, body, framing, connection outcome.
  Every generated value is checked against its class (date format, alphabet and length,
  counter order, randomness across runs, computed lengths). Over TLS the application bytes
  are compared. Plain bytes sent to a TLS port are compared by the shape of the answer.
- **Fingerprints**: per TLS probe, JA3S, certificate shape, session behaviour and HTTP
  header order; per TLS service, JARM. JA4S is not computed and TCP/IP fingerprints are not compared
  (a captured stack persona is under `tcpip/`; the gate does not use it).
- **Consistency**: relations the references keep between HTTP and HTTPS (`Server` header,
  `Location` hosts, certificate names).
- **Provenance and persona separation**: every response byte is accounted for, and no value
  of the reference instance (host names, persona facts, certificate) survives as a literal,
  except those a `compiler.yaml` accepts by name.

Not proved:

- Anything about requests outside the sets. The held-out result shows how far that goes.
- Timing. Tools. Detectors.
- The TLS handshake beyond the fingerprints above (see `tls/` below).
- Behaviour with another persona than the illustrative one, under load, after long uptime.
- Connection-policy values the captures do not determine: the compile report lists each
  derived value with its probes (`connection-policy`) and each default with the reason
  (`connection-policy-unknown`).

## Privacy

Before a profile is committed, the bundle and reports are checked for the host name, user
name, home paths and network addresses of the machine that produced them. Addresses that do
appear are the lab's own: loopback ports of the gateway, the lab's internal network
(`10.231.0.0/16`) and literal targets of the corpus probes. The persona (Northwind Trading,
`*.example` domains, an Ofcom drama telephone number) is fictitious.

## Other protocols

Profile bundles are HTTP only. The captured behaviour of the other references is kept as
engine personas beside the engines, each written and tested by its protocol crate; nothing is
duplicated here. Under `crates/<crate>/tests/fixtures/captured-<reference>/`, among others:

| lab reference | crate | where each value comes from |
|---|---|---|
| `openssh-10.0p1` | rsh-proto-ssh | `PROVENANCE.md` |
| `postfix-3.10.13` | rsh-proto-smtp | `PROVENANCE.md` |
| `postgres-18.7` | rsh-proto-postgres | `PROVENANCE.md` |
| `openldap-2.6.10` | rsh-proto-ldap | scenario ids in comments of `persona.yaml` |
| `samba-4.22.11` | rsh-proto-smb | `PROVENANCE.md` |
| `redis-8.12.2` | rsh-proto-redis | `PROVENANCE.md` |
| `vsftpd-3.0.5` | rsh-proto-ftp | `PROVENANCE.md` |

## TLS behaviour (`tls/`)

`tls/<product>/<version>/` holds the TLS behaviour of a lab reference, taken with
`rsh-lab tls` against variant A (crates/rsh-lab/README.md, "TLS behaviour of a server"):
`observation.json` (what the server did), `persona.yaml` (the `rsh_tls` persona compiled from
it), `provenance.json` (where each value comes from), `check.json` (what still differs when the
persona is served and observed again) and `source.yaml` (reference, image, date, and what
changed against earlier captures). The files are those of 2026-12-24, on x86_64. These are
personas, not bundles: no gate result comes with them. The time limits of a handshake were
measured, its latency was not.

| reference | how TLS starts | fields `check.json` lists |
|---|---|---|
| nginx 1.30.9 | direct | none |
| nginx 1.28.3 | direct | none |
| apache-httpd 2.4.72 | direct | none |
| wordpress 7.2.0 (the lab's Apache 2.4.71 image) | direct | none |
| phpmyadmin 5.2.3 (Apache; its HTTPS host is added by the lab) | direct | none |
| vsftpd 3.0.5 | `AUTH TLS` | 1: the `CertificateRequest` it sends |
| postfix 3.10.13 | `STARTTLS` | none |
| openldap 2.6.10 | StartTLS | none |
| tomcat 11.0.30 (JSSE) | direct | 39, among them ClientHellos the server answers and the persona refuses; taken with an earlier observer, not taken again |

The certificate's own key and values differ, as they must, and are not listed. `check.json`
covers what the observer asks. A wider set of scripted hellos and records, not part of it, found more
(crates/rsh-tls/README.md, "Differences from the lab's references"). Among them:

- `rsh-tls` cannot send a `CertificateRequest` (vsftpd);
- nginx reads a plain request on a TLS port whole before it answers, and picks other pages for
  some requests; the persona answers earlier;
- Postfix answers a client that offers raw public keys with one; the persona sends the X.509
  chain;
- some rare hellos are served by the persona and refused by the references;
- broken first messages, resumption offers, and records around and after the handshake draw
  other alerts in several cases, or are accepted on one side only;
- vsftpd's `500 OOPS` lines differ in some cases, the end of stream during a handshake among
  them.

A decoy using these personas can be told apart by each of them. vsftpd also refuses any ALPN
name but `ftp` with `no_application_protocol`; the persona reproduces that. No other reference
has a TLS observation here.

## What a visitor notices

- **A resource is answered only in the forms it was asked in.** Elsewhere the answer is 404:
  another method, an IP `Host`, a directory without its slash unless that was asked, a path
  written another way. The forms sets ask their resources with `Connection: close`,
  keep-alive and no `Connection` header; resources asked by the other sets may have one form
  only. Nothing merges forms that differ only in that header.
- **HTTP/1.0.** nginx 1.30.9 and Apache answer it, with and without `Host`, for the
  resources of their site, and `OPTIONS` and `POST` for its files. nginx 1.28.3 and WordPress
  answer it only where a set asked: on most known paths, 404. A few forms are held-out
  requests and are not compiled (`/about.html` and `/assets/js/site.js` with HTTP/1.0
  keep-alive, `POST /about.html` without `Connection`, among others): 404.
- **nginx 1.30.9, `OPTIONS`**: an unknown path of one segment is answered 405 (a rule
  learned from the files of the root), a deeper one 404. The reference was not asked either.
- **WordPress**: `/?a=1` (a query nothing asked) is a 404; WordPress answers its front page.
- **HTTP/2.** The nginx TLS personas offer `h2`, as their references do; the other TLS
  personas do not. HTTP/2 personas for nginx 1.30.9, nginx 1.28.3 and Apache 2.4.72 are under
  `h2/`. A farm gets one with `catalog.h2_personas` (name to file) and
  `catalog.h2_by_profile` (profile to name; `crates/rsh-farm`), and refuses an HTTPS service whose TLS persona offers `h2` while
  none is configured. No bundle was captured over HTTP/2: read the warning in
  [`h2/README.md`](h2/README.md) before serving it. The lab replica negotiates `h2` and does
  not answer it: use `curl --http1.1`.
- A timer the engine does not have gives no answer of the kind: an unfinished body waits.
- No release gate passes: `tools`, `detectors` and `timing` are not measured, held-out
  requests differ, and JARM differed when it was measured (above).
- Every bundle is compiled from one instance (variant A): persona bindings are `unconfirmed`.
  A short persona value inside other text can be bound by coincidence. WordPress accepts the
  page slugs `about` and `contact` as literals for that reason: a decoy with other slugs still
  answers these paths and writes some of these words.
- A chunked page has one chunk that grows with what is echoed into it; a second varying chunk
  keeps its captured size, so it ends at another place in the page than the product's would.
- The gate ran with the engine's default handshake timeout of 15 s, so the set's `tls-idle`
  differed for Apache. The personas in `tls/` now carry the measured time limits
  (crates/rsh-tls/README.md); the set was not replayed with them.
- The engine sends `100 Continue` to every request that asks for it (above).
- nginx's `keepalive_requests` is not reached by any probe: the engine default applies.
- A value echoed from inside a request part has no expression (WordPress XML-RPC).
