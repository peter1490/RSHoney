# lab/tools — corpus generator, validator, smoke runner and external tool wrappers

Everything here runs only against lab references (lab/README.md). Output goes to `lab/out/`
(git-ignored). Python scripts need Python ≥ 3.10. The validator and the smoke runner also need PyYAML:
their `.sh` launchers use `uv` with the pinned `pyyaml==6.0.3` from inline script metadata when `uv`
is installed, and otherwise `python3` with PyYAML.

## Corpus

| file | purpose |
|---|---|
| `gen-corpus.py` | writes `lab/corpus/<set>/*.yaml` and each set's `README.md`; `--check` exits 1 if anything would change |
| `corpus/gen_lib.py` | format v1 emitter (YAML literals with FORMAT escapes; a literal `{{` becomes `\x7b\x7b`), probe and step builders, HTTP request/chunked/form builders with computed lengths, BER/LDAP, MySQL, PostgreSQL and SSH encoders, nmap-service-probes reader |
| `corpus/sets_http.py`, `sets_wordpress.py`, `sets_services.py` | the probe definitions, one function per file of a set |
| `validate-corpus.py` / `.sh` | independent checker of the corpus and of every `lab/refs/*/*/target.yaml`; `--self-test` runs 18 built-in cases |
| `run-probes.py` / `.sh` | smoke executor: runs a set against a running target and prints what came back |

```sh
python3 -I lab/tools/gen-corpus.py && lab/tools/validate-corpus.sh
lab/tools/run-probes.sh lab/refs/httpd-2.4.72/a/target.yaml lab/corpus/http-core --skip-slow --json lab/out/probe-runs/x.json
```

**Generator rules.**
- Lengths are always computed, never typed: Content-Length, chunk sizes, BDAT sizes, RESP bulk
  lengths and every binary length field. A `{{rand.*:N}}` counts as N bytes. A `{{target.*}}` or
  `{{client.*}}` inside a counted body is rejected, because its length is unknown until run time.
- A probe keeps at most one `class:` tag (the last one given).
- The output is byte-for-byte deterministic. Files that carry the GENERATED header and are no longer
  produced are removed.
- To change a probe, edit the generator and re-run it. Bump `VERSION` in `gen-corpus.py` once the
  corpus has been used to gate a profile (FORMAT.md §2). It is still 1: nothing has been gated yet.

**Validator checks, beyond YAML parsing.**
- Every FORMAT v1 rule:
  - document keys; set name matches the directory; same `version` in every file of a set;
  - kebab-case ids, unique across the set; tags;
  - transports, and step shapes and ranges;
  - escapes, decoded the way `crates/rsh-lab` does: raw `{{ … }}` found first, literals decoded
    separately;
  - placeholder grammar, length range and consistent `#name` reuse;
  - `starttls` and `close` rules.
- Framing across the concatenated sends of each probe. Probes tagged `malformed` are exempt.
  - HTTP Content-Length and chunked sizes;
  - SMTP BDAT sizes;
  - Redis RESP bulk lengths.
- Every probe's service exists in some lab target.
- The structure of every `target.yaml`.

`rsh-lab corpus lint` (crates/rsh-lab) is the loader's own linter. Both report
0 errors and the same 2 intended warnings: the half-close probes have no `recv`.

**run-probes.py** is not the capture rig. Use `rsh-lab capture` for anything that feeds the analysis.
- It connects only to loopback or `10.231.0.0/16` addresses taken from a lab `target.yaml`.
- It expands placeholders, including named `rand` values, and runs TLS with a permissive context.
- For each probe it reports the end reason of every `recv` (fin, idle, timeout…), the byte count and
  the first response line.
- `--skip-slow` leaves out the probes tagged `slow` or `class:timeout`. The results it reported on
  the references are summarised in each reference's README.

## External tool wrappers

```sh
lab/tools/fetch-tools.sh                  # once: fetch + verify tools.lock, build rshlab/webtools, pull nmap and wpscan
lab/tools/fetch-tools.sh --wpscan-db      # also snapshot the wpscan database (contacts wpscan.org only)
lab/tools/fetch-tools.sh --no-wpscan      # without the wpscan image (no WordPress reference)
lab/up.sh wordpress-7.2.0
lab/tools/nmap.sh    wordpress-7.2.0 b    # -sT -sV -sC --version-intensity 7 on the internal ports
lab/tools/whatweb.sh wordpress-7.2.0 b    # -a 3, http:// and https://<persona host>/
lab/tools/nuclei.sh  wordpress-7.2.0 b    # default profile; --full for every http/ssl/network/javascript template
lab/tools/wpscan.sh  wordpress-7.2.0 a    # WordPress references only
lab/tools/honeypot.sh nginx-1.30.9 a      # honeypot-detection templates only
```

`rsh-lab tools` compares one tool; `rsh-lab measure` runs all of these against a reference and
a decoy and records the gate (crates/rsh-lab/README.md). `RSHLAB_TOOL_OUT` moves the output of
the wrappers from `lab/out/tools/`.

| tool | pin | how it runs |
|---|---|---|
| nmap 7.98 | `instrumentisto/nmap:7.98@sha256:96f6ed19…0827` | unprivileged connect scan (`-sT`); no raw sockets |
| WhatWeb 0.6.4 | source tarball + gems `addressable 2.10.0`, `public_suffix 7.1.0` (`tools.lock`) | in `rshlab/webtools:whatweb0.6.4-nuclei3.11.1`, built offline on `ruby:3.4.13-alpine3.25@sha256:3af758c1…b3ea` (341 MB) |
| nuclei 3.11.1 | release zips for arm64 and amd64, matching the project's published checksums | same `rshlab/webtools` image, with `-duc -ni` (no update check, no interactsh) and rate 50 req/s |
| nuclei-templates v10.5.4 | tag archive, SHA-256 in `tools.lock` | extracted to `lab/out/cache/tools/nuclei-templates-10.5.4/`, mounted read-only |
| WPScan 4.2.1 | `wpscanteam/wpscan:v4.2.1@sha256:428abd3f…720d` | `--no-update`; the database snapshot is mounted read-only and its `SHA256SUMS` is copied into each run directory |
| UnaPibaGeek/honeypots-detection `b2a194f8` (MIT) | commit archive, SHA-256 in `tools.lock` | nuclei templates used by `honeypot.sh` beside the official `honeypot` ones |

**Honeypot detectors.** Looked for on 2026-12-23: public detectors with a permissive licence that
can be pinned and run offline are nuclei's own honeypot templates and the template set above.
Not used: honeydet and checkpot (GPL). `honeypot.sh` writes `nuclei.jsonl` (no file means no
match).

nuclei runs from the release binary because the official `projectdiscovery/nuclei:v3.11.1` image is
1.22 GB. The webtools image has no browser, so **headless templates never run**. The default nuclei
profile is:
- technology detection, exposed panels and TLS;
- the honeypot-detection templates (`http/honeypot`, `network/honeypot`). A real reference must not
  match these, and a decoy must not either;
- on WordPress references, also the WordPress misconfiguration and vulnerability directories.

Non-web references get `network/detection`, `network/honeypot`, `ssl` and `javascript/enumeration`
instead.

**Pins.** The GitHub codeload archives (WhatWeb and the templates) have no published checksum. They
were hashed on first download (2026-12-15; the honeypot templates 2026-12-23) and are verified on
every later fetch. The wpscan database
is a dated snapshot (`.last_update` and `SHA256SUMS` in `lab/out/cache/tools/wpscan-db/`). It is not
in git, so a fresh checkout fetches a newer one. Keep the run directory's `wpscan-db.SHA256SUMS` with
any result you compare.

`wpscan.sh` takes WPScan's exit code 5 (`ExitCode::VULNERABLE`: the scan finished and found a
vulnerability) as a finished run when `wpscan.json` was written; every other code but 0 is a
failed run.

**Safety.** Every wrapper resolves its target through `tool_target` in `lib.sh`, which refuses to run
unless all of the following hold:
- the reference's `target.yaml` names an `rshlab-*` network;
- that network exists and is `internal: true`;
- the compose service is running;
- its address is in `10.231.0.0/16`.

The tool container is then started:
- attached **only** to that internal network, so it has no egress and cannot reach any other host;
- with `--add-host <persona host>:<ip>`, so Host and SNI are real;
- with `--memory 1g --pids-limit 512 --security-opt no-new-privileges`;
- named `rshlab-tool-<tool>-<pid>`, and removed afterwards.

The only command that uses the internet is `fetch-tools.sh` (downloads listed in `tools.lock`, image
pulls, and the wpscan database with `--wpscan-db`). It never contacts a lab target.

Output: `lab/out/tools/<tool>/<ref>-<variant>/<UTC stamp>/`. The tool's own files sit next to
`console.log` (the console output) and `run.txt` (the command line, image, target and exit code).
The run directory is world-writable, because the tool container runs under another user id.

**Comparing two runs.** `compare.py <tool> <reference-run> <candidate-run>` keeps only what a
tool concluded: addresses, clocks, durations and counters are left out. Of a certificate's
dates, which belong to the installation, only the validity period is compared, and `Date`
headers quoted by nmap are masked. Exit 0 same, 3 different.

## nmap-derived probes and licensing

`gen-corpus.py` reads `nmap-service-probes` from the pinned nmap image (cached in
`lab/out/cache/nmap/`) and turns its TCP probes with rarity ≤ 7 into the `nmap.yaml` file of
http-malformed, smtp, ssh, ftp, mysql, postgres, redis and ldap. Each probe is tagged `tool:nmap` and
`nmap-rarity:N`, and reads until close or until nmap's own `totalwaitms`. A timeout end is therefore
expected for these probes: it is how nmap itself waits.

The payloads come from Nmap, which is distributed under the Nmap Public Source License (NPSL,
https://nmap.org/npsl/). They are kept here only as test inputs for the lab and are attributed in each
generated file's header (file revision and image digest). Before any redistribution of the corpus
outside this project, check the NPSL terms, or drop the `nmap.yaml` files: they are generated, and
`gen-corpus.py` can simply not emit them.
