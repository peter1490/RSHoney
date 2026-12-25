# phpMyAdmin 5.2.3

Compiled from captures of the Golden Lab reference `phpmyadmin-5.2.3`
([lab/refs/phpmyadmin-5.2.3](../../../lab/refs/phpmyadmin-5.2.3/README.md)): the official image
`phpmyadmin:5.2.3-apache`, pinned by digest (Debian 13.8, Apache 2.4.72, PHP 8.3.38,
OpenSSL 3.5.10), in front of MariaDB 11.8.10, persona a (northwind), captured 2026-12-24. TLS
comes from [profiles/tls/phpmyadmin/5.2.3](../../tls/phpmyadmin/5.2.3). The image serves plain HTTP
only: the HTTPS virtual host is Debian's default `ssl.conf`, added by the lab, so how a real
installation ends TLS is an assumption.

| | set | probes | captures (5 repetitions each) |
|---|---|---|---|
| compiled | [`lab/corpus/phpmyadmin`](../../../lab/corpus/phpmyadmin/README.md) | 754 (645 in clear, 109 over TLS) | `…20261224T105027Z-eb3d`, `…20261224T111928Z-83d0` |
| held out | `lab/corpus/phpmyadmin-holdout` | 38 | `…20261224T014125Z-ab50` |

The bundle has 831 routes (182 of them derived by the compiler from captured pairs). Its login page
answers a wrong password with MariaDB's error for the user name sent; **no password logs in**.

Work on this profile stopped here: the findings of its first review are open and the gate fails. Do
not deploy it.

## Measured

`reports/build.md` and `reports/measure.md`; the gate fails.

| check | state | numbers |
|---|---|---|
| tools | passed | nmap, whatweb, nuclei: same verdict on the reference and the replica (3/3) |
| bytes | **failed** | 747/754 probes byte-identical after normalisation; 1798 replica answers, 0 misses |
| fingerprints | **failed** | 1120/1126 probe fingerprints equal; the first difference is a probe that was dropped |
| consistency | passed | 8/8 relations between the two services |
| detectors | **failed** | 20 hits (ports, protocols, limits); 7 of 8 checks ran (`authentication` does not apply) |
| timing | not measured | refused by `measure`: too noisy to judge |
| generalisation | **failed** | 12/38 held-out requests byte-identical |

## What fails, and why

**Probes dropped by the compiler** (`--partial`, `reports/compile.md`; 9, of which `fail-admin`
and `tls-fail-admin` are answered identically in the replay all the same, which leaves the 7
probes of `bytes`):

| probes | why |
|---|---|
| `fail-admin`, `tls-fail-admin`, `fail-quote` | the page repeats a user name that the request also holds as a written value (`admin` is the password too; the quote string): nothing tells an echo from a constant |
| `fail-no-token`, `tls-fail-no-token`, `root-revisit`, `tls-root-revisit` | the first of the three `Set-Cookie` headers repeats the session cookie of the request, which is only a part of the `Cookie` header: the replica writes a new value there |
| `fail-session-no-token`, `fail-bad-token` | same request shape as a right login form, other answer: phpMyAdmin checks the token against the session, the bundle does not. The replica says `Access denied` where phpMyAdmin shows the login page without an error |

**Detector hits** (`reports/measure.md`), 20:

| check | hits | what |
|---|---|---|
| `ports` | 1 | the surfaces declare the lab's published ports (18310, 18311): the compiler takes them from the target definition, as in the other profiles; a deployment sets its own |
| `protocols` | 14 | a greeting of another protocol (SSH, SMTP, FTP, Redis, RTSP, the HTTP/2 preface, noise), on both ports: Apache answers 400 and closes; the replica answers 404 or nothing and keeps the connection. No set sends such a greeting |
| `limits` | 5 | a request target of 4096 or 8100 bytes (403 from Apache, 404 here); a header value of 8100 bytes (200 there, 400 here: the derived limit is a line of 8109 bytes); a declared body of 10^12 bytes and a body never finished (Apache answers and closes, the latter after 10 s; the replica says nothing, the latter for 60 s) |

**Timing** is not measured: `measure` refused the run (in the `login` class it would not have seen
a 1 ms shift). The same run nevertheless shows the replica slower than the reference in all ten
classes (medians 3.2 to 5.9 ms against 1.1 to 3.3 ms; login 13.9 against 8.9 ms). The bundle pads
to the latency classes of its captures, which were taken on a loaded machine; capture again on a
quiet one before relying on it.

**Held-out requests** (26 of 38 fail):

| count | requests | what the replica does |
|---|---|---|
| 16 | requests never captured: two other application routes, `?lang=es`, the theme without its version query, `/%52EADME`, `/./ChangeLog`, `//index.php`, `PATCH` and `SEARCH` of `/`, `autoload_real.php`, the documentation glossary, the left logo, the directories `/themes/pmahomme/img/` and `/vendor/composer/`, `url.php` to another site, a login posted without the page first | 404 |
| 4 | captured targets in a form that was not: another query, `HEAD /ChangeLog` keep-alive (left out of the compiled set because this set asks it), `HTTP/1.0` twice (one over TLS) | 404 |
| 1 | `If-Modified-Since` on a file | 200 instead of 304 |
| 3 | a `HEAD` miss with `Connection: close`, an `HTTP/1.0` keep-alive miss, an `HTTP/1.0` request for a directory without its slash | the connection is kept where Apache closes it, or `Keep-Alive` is missing |
| 2 | over TLS: a missing path, and a login form with the plain-HTTP cookie name | `Port 80` in the error page; plain-HTTP cookie names |

## What a client can notice

Seen by asking the served bundle, beyond what the sets ask:

- **The form token gives the replica away from one login page.** phpMyAdmin's `token` is the hex of
  16 printable ASCII bytes: all 28720 bytes of the 1795 tokens in the three captures lie in
  `21`..`7e`. The replica draws 32 uniform hex digits, so nearly every token it serves holds a byte
  outside that range. The gate does not see it (random fields are masked), and neither the analysis
  (`random HexLower len 32`) nor `compiler.yaml` can say it. Cookie and `set_session` values are
  uniform in both.
- **Anything never captured is Apache's 404**, also where phpMyAdmin would answer: other routes and
  query strings, other files of the distribution, `OPTIONS`/`PUT`/… on paths where they were not
  asked. The corpus covers what the login page links, the version files and the usual scanner paths.
- **Some answers over TLS are the plain-HTTP ones.** A miss says `Port 80`: the compiler has one miss
  answer, and TLS probes were kept out of its path rules, which are blind to the surface. A login
  posted over TLS with the plain-HTTP cookie names (`phpMyAdmin=…; pma_lang=…`) gets plain-HTTP
  cookie names back, where phpMyAdmin answers with the `__Secure-` ones.
- **A miss closes late for `HTTP/1.0` and for `HEAD` with `Connection: close`**: the replica waits
  its 5 s idle time. The miss answer is a missing path asked without a `Connection` header, so that
  misses keep the connection as Apache does; with a `close` answer there instead, the replica
  answered 1 of 1100 pipelined requests (Apache: 101) and the held-out score was 13/38.
- **User names with quotes or `<>&`** are written back with other escaping: phpMyAdmin writes
  `'` as `&#039;` and `"<>&` twice (`&amp;lt;`), the replica writes `&#39;` and `&lt;`.
- **The login page is never compressed**, whatever `Accept-Encoding` says (the compiler turned a
  compressed page with a token inside into random bytes; those probes were removed).
- **Compression follows the captured requests, not mod_deflate**, and only on kept connections:
  - `theme.css`, `jquery.min.js` and `messages.php` are compressed for `gzip, deflate`, `gzip` and
    `gzip, deflate, br, zstd` spelled so; `curl --compressed` and other spellings get them plain.
  - The documentation pages are compressed for any `Accept-Encoding` but `identity`.
  - The other scripts and styles are compressed for any `Accept-Encoding`, `identity` included.
  - `/doc/html/` is also compressed for a request **without** `Accept-Encoding` whose `Accept` is
    not `*/*` (a class rule learned from compressed requests only).
- **The session is not remembered**: a wrong token is answered like a right one.
- Request limits are bracketed, not measured (`max_header_line` 8109, `max_request_line` 8116).

## How the sets changed between gate runs

The held-out set was written before any gate result and has not been edited since
(`sha256sum lab/corpus/phpmyadmin-holdout/requests.yaml` →
`51a99631c50bde3314081ee6f580a4fd4009b88df81f79f8a7cdd7b115f75cd8`). The compiled set and
`compiler.yaml` **were** changed after gate runs, by someone who had read which held-out requests
failed, so the 12/38 above is not a blind figure. The only blind one is the first gate run (394
compiled probes, before any of those changes): **10/38**. Later runs: 12/38 (461 probes), 13/38
(754 probes), 12/38 (754 probes, this bundle). The changes: missing paths in more forms, limit and
idle probes, TLS answers kept out of class rules and asked in clear too, `Accept-Encoding` probes,
more login forms over TLS, every file and page in the three `Connection` forms, and the miss answer.

## Repeat

From the checkout root; the reference must be up for the captures and for `measure`.

```sh
(cd crates/rsh-lab && cargo build --release)          # binary: target/<lane>/release/rsh-lab
python3 -I lab/tools/corpus/sets_phpmyadmin.py --check
lab/up.sh phpmyadmin-5.2.3 --no-build
for set in phpmyadmin phpmyadmin phpmyadmin-holdout; do      # the compiled set twice
  rsh-lab capture --corpus lab/corpus/$set --target lab/refs/phpmyadmin-5.2.3/a --reps 5 --out lab/out/captures
done
rsh-lab analyze <capture-1> <capture-2> --out lab/out/work/phpmyadmin-5.2.3/phpmyadmin.json \
        --report profiles/phpmyadmin/5.2.3/reports/analysis-phpmyadmin.md
rsh-lab compile --analysis lab/out/work/phpmyadmin-5.2.3/phpmyadmin.json --captures <capture-1> <capture-2> \
        --config profiles/phpmyadmin/5.2.3/compiler.yaml --out profiles/phpmyadmin/5.2.3/bundle \
        --report profiles/phpmyadmin/5.2.3/reports/compile.md --partial
rsh-lab build --bundle profiles/phpmyadmin/5.2.3/bundle --corpus lab/corpus --reps 2 \
        --tls-persona profiles/tls/phpmyadmin/5.2.3/persona.yaml --held-out <holdout-capture> \
        --captures-out lab/out/replica-phpmyadmin \
        --json profiles/phpmyadmin/5.2.3/reports/build.json --report profiles/phpmyadmin/5.2.3/reports/build.md
rsh-lab measure --bundle profiles/phpmyadmin/5.2.3/bundle --reference phpmyadmin-5.2.3/a \
        --tls-persona profiles/tls/phpmyadmin/5.2.3/persona.yaml \
        --report profiles/phpmyadmin/5.2.3/reports/measure.md      # needs lab/tools/fetch-tools.sh --no-wpscan
lab/down.sh phpmyadmin-5.2.3
```

Two captures are needed: from one alone the analysis reads chance positions in the hex tokens as
fixed ones.
