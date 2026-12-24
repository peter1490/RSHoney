# rsh-attrib

Attribution of decoy observations (docs/06 §4). Given one transaction a decoy saw, plus its
session, the crate answers: *which known exploit or scanner check is this, which stage
(check, trigger, payload delivery, execution, interactive), which tool, which ATT&CK
techniques, and what kind of source sent it.* Every answer comes with a confidence and
the evidence behind it. The crate favours precision and honest confidence over coverage.
When nothing is known it says nothing rather than guess.

It is a synchronous library with no I/O. Attribution itself does not allocate unboundedly,
has no lock and no `async`. Everything an attacker could influence is bounded by `Limits`.
The only file access is loading rule and template directories that the operator names, and the
payload files that templates under them refer to.

The rule language and the other source formats are specified in
[`SIGNATURES.md`](SIGNATURES.md).

## What it does

* **Signatures** (YAML, strict loader, precise errors): string, byte-pattern, regex
  (linear-time) and numeric operators, with transforms (URL decoding once or repeatedly,
  lower-casing, path normalisation, base64 and hex decoding, NFKC, over-long UTF-8, HTML
  entities, white space). They combine with `all` / `any` / `not` / `at_least`, and support
  multi-step session signatures (ordered or unordered, with a time window). A signature
  yields vulnerabilities, product, stage, tool, techniques, confidence and references.
* **Compiled matcher**: each rule's required literals feed one Aho-Corasick prefilter per
  (field, transform chain) view. Field views are computed lazily and shared between rules.
  Only candidate rules are verified. 5 000 generated rules parse and compile in about
  0.25 s (debug build), and a non-matching observation takes about 0.1 ms.
* **Three sources combined** (docs/06 §4.3):
  1. vuln-pack signatures, *certain* when the decoy's route annotation names the pack;
  2. IDS alert records in the EVE JSON layout, with a configurable mapping from rule
     metadata and references to vulnerabilities and techniques, and a flow/time join index;
  3. a reverse index over community-format scanner templates (a directory): request
     shapes labelled with the template's vulnerability at stage `check`.

  Precedence and confidence arithmetic are documented (SIGNATURES.md §8). Every
  contributing source is kept.
* **Tool library**: tools are described by weighted indicators (user agents, header order,
  TLS/HTTP2 fingerprints given as strings, payload markers, request sequences, timing
  cadence). Indicators are sticky within a session and combine as `1 − Π(1 − w)`.
  [`rules/tools.yaml`](rules/tools.yaml) describes 18 tools from recorded runs: curl, wget,
  python-requests, Go `net/http`, Go `x/crypto/ssh`, zgrab2, nmap, masscan, nuclei, ffuf,
  WhatWeb, WPScan, Nikto, sqlmap, hydra, libssh, OpenSSH and headless Chromium. Load it with
  `Library::add_dir` like any rule directory.
* **Source classification**: research scanner, own tooling, commodity bot, exploit sprayer,
  hands-on operator, targeted, or unknown. It works over session features and CIDR / ASN /
  forward-confirmed reverse-DNS / user-agent lists, and returns the class, the deciding
  features and a confidence. A research scanner is recognised by its network, system or
  verified name only: its user agent, which anyone can send, is recorded and decides
  nothing. Every weight and threshold is configuration
  (`ClassifierConfig`, `ClassifierWeights`).
* **Feature extraction**: a `FeatureExtractor` turns the session's observations, their
  attributions and the decoy's responses into the classifier's `SessionFeatures`
  (adaptation events, organisation-specific names, branded share, timing, targets,
  behaviours, exploits, interactive commands, tool, furthest stage, automatic follow-up),
  over a bounded, serialisable `FeatureTracker` per session.
* **Stage tracking** per session: the furthest stage, a transition record with evidence for
  each advance, and the furthest stage per vulnerability.

## Public API sketch

```rust
use rsh_attrib::*;

// Load (strict; RuleError has origin:line:column, rule id, path, message).
let limits = Limits::default();
let mut lib = Library::new();
lib.add_dir(Path::new("/etc/rshoney/signatures"), &limits)?;        // -> Result<LoadSummary, RuleError>
lib.add_yaml("pack-x.yaml", &text, &limits)?;

// Scanner templates (lenient; skipped templates are reported, not fatal).
let mut tb = TemplateIndexBuilder::new(TemplateConfig::default(), limits.clone());
tb.add_dir(Path::new("/srv/templates"))?;                            // -> std::io::Result<()>
// (`add_dir` sets the root that payload files are read from; with `add_yaml`, call set_root.)
let (templates, report): (TemplateIndex, TemplateLoadReport) = tb.build();

// Compile once, share as Arc<Attributor>.
let attributor = Attributor::new(lib, templates, AttributorConfig::default())?;

// Per transaction.
let obs = Observation { protocol: "http".into(), http: Some(HttpObservation { .. }), .. };
let a: Attribution = attributor.attribute(&obs);                     // stateless; uses obs.prior
let mut session: SessionState = attributor.new_session();
let a = attributor.attribute_in_session(&obs, &mut session);         // caller keeps state
session.stages();                                                    // &StageTracker

// Session checkpoints: rules and tool indicators named by id, so a changed library drops
// only the progress of rules that no longer exist; limits are re-applied on restore.
let snap: SessionSnapshot = attributor.snapshot_session(&session);   // serde
let session: SessionState = attributor.restore_session(&snap)?;      // Err only on version

// IDS alerts.
let (alerts, errors) = IdsAlert::parse_eve_lines(bytes, 10_000);
let mut index = IdsAlertIndex::new(100_000, 5_000);
for al in alerts { index.insert(al); }
obs.ids_alerts = index.matching(&obs.connection, Some(&target), obs.ts_ms, 64);

// Source classification.
let classifier = Classifier::new(ClassifierConfig { own_tooling, research_scanners, .. })?;
let c: Classification = classifier.classify(&SessionFeatures { .. });

// Features extracted from the session instead of computed by the caller.
let fx: &FeatureExtractor = classifier.feature_extractor();   // from ClassifierConfig::features
let mut t: FeatureTracker = fx.new_tracker();                 // serde; one per session or source
fx.observe(&mut t, &obs, Some(&attribution));                 // every transaction
fx.observe_response(&mut t, response_bytes);                  // what the decoy answered
fx.observe_decoy(&mut t, "dcy_web1", true);                   // branded, when lists do not say
fx.set_network(&mut t, Some(64_500), Some("host.example"), true);
let c: Classification = classifier.classify_tracked(&t);      // = classify(&fx.features(&t))
let mut many = FeatureTrackers::new(100_000);                 // bounded map, LRU eviction
let t = many.entry("ses_1");
```

`Attribution` (serde) has `vulns`, `stage`, `product`, `techniques`, `tool`,
`confidence`, `primary`, `findings: Vec<Finding>` (per vulnerability: confidence,
`certain`, best source, contribution indexes), `tools: Vec<ToolAttribution>`,
`contributions: Vec<Contribution>` (every source, with evidence and sequence step
evidence), `notes` and `session_furthest_stage`.

## Descriptor reference

| descriptor | type | where |
|---|---|---|
| signature / tool files | YAML, `version: 1` | SIGNATURES.md §1–5 |
| shipped tool signatures | the same | `rules/tools.yaml` |
| IDS records | EVE JSON lines | SIGNATURES.md §6, mapping `IdsMapping` |
| scanner templates | community YAML format | SIGNATURES.md §7, `TemplateConfig` |
| combination | `CombineConfig` (`max_uncertain_confidence`, `min_report_confidence`, `pack_route_confidence`) | SIGNATURES.md §8 |
| attributor | `AttributorConfig` (limits, combine, ids, `tool_min_confidence`, `stage_min_confidence`) | `src/attributor.rs` |
| classifier | `ClassifierConfig` (lists, thresholds, `weights: ClassifierWeights`, `runner_up_penalty`, `features: FeatureConfig`) | `src/classify.rs` module docs |
| feature extraction | `FeatureConfig` (`org_terms`, `org_domains`, `org_usernames`, `own_names`, `branded_decoys`, `branded_personas`, `interactive_protocols`, token and set bounds, `follow_up_window_ms`) | `src/features.rs` module docs |
| defaults | every default confidence, weight and threshold, by name | `rsh_attrib::defaults` |
| limits | `Limits` | SIGNATURES.md §9 |

Every configuration struct is serde-deserialisable with defaults and `deny_unknown_fields`.

## Measured

All numbers below come from the programs in `examples/`, run on 2026-12-24 (UTC) over traffic
recorded on the rig of `capture/` (an internal Docker network without egress). They say what
this crate does on that traffic; traffic from the internet will differ.

### Scanner templates: what can be indexed

`cargo run --release --example template_coverage -- <templates>` over nuclei-templates
v10.5.4, the release `lab/tools` pins (MIT): of 14 632 templates read, **7 825 (53.5 %)** are
indexed, with 12 762 HTTP and 187 network shapes.

| block | templates | indexed |
|---|---|---|
| `http` | 12 500 | 7 703 (61.6 %) |
| `network` / `tcp` | 302 | 117 (38.7 %) |
| `javascript` | 199 | 19 (9.5 %) |
| `headless` | 224 | 11 (4.9 %) |
| `code` | 961 | 10 (1.0 %) |
| `ssl` | 42 | 1 |
| `dns`, `file`, `websocket`, `workflow` | 34, 448, 1, 207 | 0 |

The largest reasons for the rest: 2 949 HTTP templates send only generic requests (what tells
them apart is the response matcher, which a request does not show); 909 are self-contained
checks of a third-party host; 872 send requests that many other templates send too, or that
any client might (logins with ordinary values, common paths), so that none of theirs would
name them; `code`, `file` and `workflow` blocks send no request that could be matched. No
template text is in the repository except the unchanged MIT templates of
`tests/fixtures/captured-nuclei-3.11.1` (8) and `tests/fixtures/captured-logins` (25), with
their licence.

### Scanner templates: how often a label is right

`cargo run --release --example template_eval -- <templates> <labelled.jsonl> [<other.jsonl>…]`.
The labelled requests are those nuclei 3.11.1 sent when run one template at a time:
`capture/nuclei_debug.py` reads which template sent what from `-debug-req`, and
`capture/wire_join.py` puts those labels on the bytes of the pcap (the printed request is not
always what was sent: it showed empty bodies for requests that had one). A label counts as
right when that template sent a request with the same method, target and body.

| | set A: every HTTP template | set B: CVE and vulnerability templates, a separate run |
|---|---|---|
| requests (of indexed templates) | 33 985 (18 307) | 8 780 (8 204) |
| sender among the labels, of the requests of indexed templates | 15 190 (83.0 %) | 7 072 (86.2 %) |
| the same, of all requests | 44.7 % | 80.5 % |
| sender among the labels, by template | 5 924 of 6 642 (89.2 %) | 3 855 of 4 488 (85.9 %) |
| labels that are right | 16 062 of 16 400 (97.9 %) | 7 344 of 7 627 (96.3 %) |
| right without / with a value of the template's own | 97.7 % / 99.2 % | 95.6 % / 99.0 % |
| requests of unindexed templates that got a label | 73 of 15 678 | 33 of 576 |

**The share of all requests on set A is low, and one template is the reason for most of it:**
`header-command-injection` sends 7 550 requests that carry nothing of their own but header
names from a word list in the query, and is no longer indexed; `cache-poisoning-fuzz`
(5 837 requests) is not either. The reader before the identification rules below named the
sender of 68.1 % of the requests of its index (22 664; 66.7 % of all) on the same bytes, with
97.3 % of its labels right.

**Requests of indexed templates that no shape of theirs matches.** With the two choosing
rules off (`min_specificity` 0, no cap on labels) 4 587 of 25 759 requests of set A still get
no label of their sender (the index built without the cap holds 8 629 templates). 338 of them
(102 templates) have a body or a path of eight letters and digits or more. The largest groups:
a path list past `max_shapes_per_template` (64 shapes per template;
`peoplesoft-default-login`, 136 requests) and host or base-URL placeholders inside a payload
item (`zip-backup-files` 40, `open-redirect-generic` 20, `server-private-keys` 17).

**Other clients.** Every recorded run of a client that is not nuclei, and the login runs of
`capture/logins.sh`; any template label on them is wrong:

| client | requests | labelled | naming a CVE | distinct templates |
|---|---|---|---|---|
| Nikto | 7 013 | 122 | 28 | 86 |
| WhatWeb | 854 | 56 | 23 | 39 |
| nmap (`-sV`, `http-enum`, `http-form-brute`) | 2 374 | 38 | 4 | 27 |
| WPScan | 2 470 | 35 | 5 | 14 |
| ffuf | 66 | 2 | 0 | 2 |
| curl, wget, python-requests, Go, Chromium, Firefox, urllib, sqlmap, hydra, masscan, zgrab2 and the other login sprays | 524 | 0 | 0 | 0 |
| total | 13 301 | 253 | 60 | |

The reader before these rules labelled 541 of the same requests, 75 of them logins. What
remains are requests that a check sends byte for byte and that carry nothing else: a scanner
asking for `/index.asp`, `/portal/info.jsp` or a WordPress theme's `style.css` is told apart
from the check that asks for it only by what comes before and after, which one request does
not show. A browser that fetches such a path gets the same label.

**What names a template** (`TemplateIndexBuilder::build`, with the whole corpus at hand):

* a path holding a word that at most `max_labels` (5) templates use, or one of at least
  `long_path_literal` (16) letters and digits, when at most that many templates send it;
* a header or body value with such a word of at least `min_identifying_value` (5) letters
  and digits. Field names (`username=`, `"password":`, XML tags) do not count;
* an `X-` header with a constant in its value and a name that at most `max_labels` templates
  set;
* a request that carries an exploit (`payload_marks`: `'`, `<`, `${`, `../` and the like)
  and whose words together are those of at most `max_labels` templates.

A shape with none of these is dropped, and a template without any shape left is not indexed
and is reported. A request gets the label when it carries an identifying value, or when its
target identifies the template and everything else the template sends is there. A generic
header (`generic_headers`) is required only when few templates set that value or it holds an
exploit.

**Confidence.** In equal numbers of requests of both kinds (set A with the 13 301 requests
above) a label without a value of the template's own is right 92.2 % of the time, and one
with such a value 99.2 % (no request of another client got one). The defaults are 0.7
without (what 92 % becomes at six or seven requests of other clients for each of nuclei's),
0.9 with (`base_confidence`, `marker_bonus`, `max_confidence`).

**How the thresholds were chosen.** `min_specificity` and `max_labels`, on set A
(`MIN_SPECIFICITY=… MAX_LABELS=… template_eval …`); `max_labels` also sets how rare a word
must be, so it changes what is indexed:

| `min_specificity` | `max_labels` | templates indexed | sender among the labels (of their requests) | labels that are right |
|---|---|---|---|---|
| 0 | unlimited | 8 629 | 82.2 % (21 172 of 25 759) | 48.9 % |
| 0.9 | unlimited | 8 629 | 82.1 % (21 137 of 25 759) | 91.8 % |
| 0 | 5 | 7 825 | 80.2 % (14 680 of 18 307) | 81.7 % |
| **0.9** | **5** | **7 825** | **83.0 % (15 190 of 18 307)** | **97.9 %** |
| 0.9 | 10 | 7 976 | 79.9 % (20 842 of 26 098) | 97.8 % |
| 0.7 | 5 | 7 825 | 83.0 % (15 200 of 18 307) | 96.0 % |

At 10 `header-command-injection` is indexed again (61.3 % of all requests), but other clients
get more labels too (at 8, on set B with the other clients: 296 requests labelled, 78 naming
a CVE, against 253 and 60). `long_path_literal` (16) was chosen on set B with the runs of
the other clients. Set B's templates are among set A's: the sets measure how well the reader
reproduces what the engine sends, and the choices were not checked on templates of another
release.

### IDS records

Suricata 7.0.10 and 8.0.8 with all 53 296 Emerging Threats open rules (all load) and the five
rules of `capture/suricata/local.rules`, on the pcap of the CVE and vulnerability templates.
`cargo run --release --example ids_eval -- <templates> <labelled.jsonl> <eve.json>…` joins
each alert to the request that raised it:

| the alert names a CVE from | Suricata 7.0.10 | Suricata 8.0.8 | default confidence |
|---|---|---|---|
| metadata or references: names the CVE sent for | 1 590 of 1 929 (82.4 %) | 1 605 of 1 938 (82.8 %) | 0.8 |
| message text only | 16 of 18 | 12 of 14 | 0.6 |
| nothing | 3 340 alerts | 3 324 alerts | 0.3 (no CVE) |

Of 5 367 alerts, 41 (v7) and 52 (v8) could not be joined to a printed request; 39 named a CVE
on a request of a template that is for none. The ET Open distribution is under the GPLv2 and
BSD licences, which allow running it; of its rules, the captured records name only ones with
sids in the BSD range 2000000–2799999 (licence beside the fixtures). The rule files are not
in the repository.

### Tool signatures

`cargo run --release --example tool_eval -- rules <records.jsonl>…`, records made by
`capture/extract.py`. A run is everything recorded under one label of `capture/capture.sh`
(one or a few invocations of one tool), attributed as one session; the most confident tool is
its answer.

| runs | tool runs | named right | named wrong | unnamed | runs of no listed tool that got a tool |
|---|---|---|---|---|---|
| used to write the rules (other versions and options of each tool, and runs hiding the user agent) | 36 | 35 | 1 | 0 | 0 of 3 |
| held out: recorded after `rules/tools.yaml` was frozen | 17 | 15 | 0 | 2 | 0 of 4 |

* The wrong one is ffuf with a browser's user agent, named `go-http`: ffuf's requests are
  those of Go's library.
* The unnamed held-out runs are ffuf with `HEAD`, an extra header and a browser user agent,
  and sqlmap with `--random-agent` and a cookie.
* Below the right tool, a run may list others. The library a tool is built on is expected
  (`go-http` for ffuf and nuclei, `libssh` for hydra, `go-ssh` for zgrab2). Two runs also
  list `curl` (0.55, on its header layout) below the right tool: that is wrong.
* The threshold `tool_min_confidence` gives the same result from 0.2 to 0.5; at 0.6 the
  held-out result is 13 named and 4 unnamed.
* Per single request the result is weaker (`tool_eval` prints both matrices): a request that
  carries no trace of its sender is left unnamed.

Confusion matrix. "Runs" lists the answer per run; "requests" counts each request or
connection attributed alone, as right / named as another / unnamed.

| actual | runs for the rules | held-out runs | requests for the rules | held-out requests |
|---|---|---|---|---|
| curl | curl 3 | curl 2 | 13 / 0 / 3 | 8 / 0 / 2 |
| wget | wget 2 | wget 1 | 5 / 0 / 2 | 3 / 0 / 0 |
| python-requests | python-requests 3 | python-requests 1 | 13 / 0 / 3 | 4 / 0 / 1 |
| go-http | go-http 2 | go-http 1 | 8 / 0 / 2 | 3 / 0 / 0 |
| zgrab2 | zgrab2 2 | zgrab2 1 | 3 / 2 go-ssh / 3 | 1 / 1 go-ssh, 1 go-http / 1 |
| nmap | nmap 2 | nmap 1 | 3428 / 0 / 115 | 7 / 0 / 5 |
| masscan | masscan 2 | masscan 1 | 4 / 0 / 0 | 1 / 0 / 0 |
| nuclei | nuclei 3 | nuclei 1 | 5034 / 159 go-http, 1 curl / 229 | 762 / 353 go-http / 228 |
| ffuf | ffuf 2, go-http 1 | unnamed 1 | 30 / 15 go-http / 5 | 0 / 0 / 15 |
| whatweb | whatweb 2 | whatweb 1 | 2 / 0 / 1 | 851 / 0 / 1 |
| wpscan | wpscan 2 | wpscan 1 | 1715 / 0 / 3 | 755 / 0 / 0 |
| nikto | nikto 2 | nikto 1 | 6298 / 0 / 664 | 384 / 0 / 382 |
| sqlmap | sqlmap 3 | unnamed 1 | 129 / 0 / 42 | 0 / 0 / 24 |
| hydra | hydra 2 | hydra 1 | 90 / 10 libssh / 4 | 30 / 0 / 32 |
| openssh | openssh 1 | openssh 1 | 1 / 0 / 0 | 1 / 0 / 0 |
| headless-chrome | headless-chrome 2 | headless-chrome 1 | 11 / 0 / 4 | 3 / 0 / 0 |
| no listed tool: Chromium with a normal user agent, Firefox, an FTP client, urllib | unnamed 3 | unnamed 4 | all 15 unnamed | all 9 unnamed |

The held-out runs were recorded by the person who wrote the rules, on the same rig, with the
same tool builds. They test that the rules do not depend on the recorded options, not that
they hold for other versions.

## Verified vs. not verified

Verified by tests: the language semantics (every operator, transform and field, error
messages and locations), obfuscation variants and near misses, sequences, windows, session
bounds, combination arithmetic, classifier decisions on synthetic sessions, and no-panic /
bounded-time properties on arbitrary observations, rule files, IDS records, templates and
template expressions. `tests/bench.rs` loads 5 000 generated rules and prints the times.

Compared with real systems:

| what | against | test |
|---|---|---|
| EVE alert reader, default metadata keys and reference URLs | records of Suricata 7.0.10 and 8.0.8 | `tests/captured_suricata.rs` |
| template reader on the requests the engine sends | 15 requests of nuclei 3.11.1 from 8 templates, taken from the pcap | `tests/captured_templates.rs` |
| the constructs the reader expands (helpers, raw lines and bodies, query form, payload lists, headers) | 108 requests of nuclei 3.11.1 from templates written for it | `tests/captured_reader.rs` |
| no template label on ordinary logins and password guessing | 47 requests of hydra, ffuf, nmap, curl and python-requests | `tests/captured_logins.rs` |
| `rules/tools.yaml` | 60 recorded runs, sampled to a few records each | `tests/captured_tools.rs` |

**Not verified against a real system:**

* No vulnerability signature ships: the only signature rules besides `rules/tools.yaml` are
  the fictional `tests/fixtures/illustrative-*.yaml` (`CVE-2099-*`), marked `UNVERIFIED`.
* The classifier weights and thresholds, the pack-route confidence, `unlabelled_confidence`,
  the marker thresholds, `payload_marks`, `min_identifying_value` and the `generic_headers`
  list were not measured one by one. All defaults are named constants in
  `rsh_attrib::defaults`.
* Template attribution was measured with nuclei as the only sender that is right, and only
  over HTTP. Network and headless shapes were not measured on traffic. No traffic from the
  internet was measured: the confidence defaults rest on the clients of the table above.
* The tool signatures cover one build of each tool per variant, listed in
  `tests/fixtures/captured-tools/PROVENANCE.md`. A tool that sends the same bytes as another
  program cannot be told apart from it.
* The feature definitions (adaptation = reuse of a token a response disclosed; organisation
  names = configured terms, domains and user names not disclosed by the decoy; interactive
  commands = commands on `interactive_protocols` or at the interactive stage; automatic
  follow-up = payload or execution stage within `follow_up_window_ms` of a trigger) are
  judgement calls, not measured on real sessions.

## Capture rig

```
export WORK=<scratch directory> NUCLEI_TEMPLATES=<lab/out/cache/tools/nuclei-templates-10.5.4>
capture/up.sh                     # nginx, OpenSSH, vsftpd and a TLS terminator, no egress
capture/capture.sh                # the runs the rules were written from
capture/capture.sh held-out       # the held-out runs
capture/capture.sh nuclei-http nuclei-cves nuclei-fixtures     # labelled template requests
python3 -I capture/nuclei_debug.py "$WORK/nuclei-http.txt" labelled.jsonl
python3 -I capture/wire_join.py labelled.jsonl "$WORK/pcap/nuclei-http.pcap" set-a.jsonl
capture/reader.sh                 # what nuclei sends per construct (tests/captured_reader.rs)
capture/logins.sh                 # ordinary logins and password guessers (needs no Docker)
python3 -I capture/extract.py "$WORK/pcap" records.jsonl     # pcaps to records (needs tshark)
capture/suricata/run.sh <image> <rules> <out> <pcap>…         # EVE records of a pcap
capture/down.sh
```

It needs root (tcpdump on the Docker bridge), Docker, tshark, the tools installed on the host
(nmap, masscan, hydra, ffuf, sqlmap, Nikto, curl) and the variables at the top of
`capture/capture.sh`.

## Known gaps

* No vulnerability signatures: these come from the lab pipeline and vuln packs.
* Tool signatures were not recorded for browsers other than headless Chromium, for Burp,
  ZAP, Metasploit, gobuster, feroxbuster or dirsearch.
* Template support covers `http` / `requests`, `headless` navigation and `network` / `tcp`
  inputs. Response matchers, multi-step flows and dynamic values, `dns`, `file`, `code`,
  `ssl` and `websocket` blocks are not read. Wildcards are coarse (any bytes). Arithmetic
  and other expressions of literals alone are kept as written, which is how nuclei sends
  them; a helper the reader does not know is a wildcard.
* A request is judged alone. Checks whose requests are all common (a path every scanner
  asks for, a login with ordinary values, header names from a word list) are not indexed or
  not named: see "what names a template".
* What identifies is decided over the templates given: a directory with few templates makes
  every word rare and names more. Load the whole corpus.
* The work of template matching grows with the length of the request target; only its first
  `max_value_len` (64 KiB) bytes are matched.
* A regex with no literal that every match must contain (`\d+x?`, or one whose only letters
  have non-ASCII case forms under `(?i)`) is verified on every observation of its protocol
  (counted in `MatcherStats::unfiltered_units`).
* Adaptation needs the decoy's responses (`observe_response`); a caller that does not pass
  them gets no adaptation events. Responses are tokenised, not parsed: a disclosed value
  inside a structure (JSON string with spaces, multi-word file name) is split into tokens.
* Organisation names are matched as substrings of the request, as written and with percent,
  `+` and `\uXXXX` escapes decoded. A name the client had to send to reach the decoy
  (`Host`, `:authority`, TLS server name, absolute target) or that the decoy presents
  (`FeatureConfig::own_names`, and what `observe_response` saw) is not counted. Names a
  client learns elsewhere (certificate transparency, DNS) and sends in a path or parameter
  are; list the decoys' names in `own_names`. The same goes for the recipient domain of an
  SMTP decoy and the domain a Windows decoy announces. Other encodings (base64, compression) are not decoded,
  and only ASCII letters are compared without regard to case. Features read at most
  `max_request_bytes` (64 KiB) of an observation, the body last.
* Body parameters are read from URL-encoded, `multipart/form-data` and JSON bodies only (not
  XML, serialised objects or compressed bodies), and only when `Content-Type` says so.
  Parameters past the limits are not matched; `http.params_incomplete` says that there were
  some (SIGNATURES.md §3.2). The reasons are not checked against what any product accepts.
* `attribute` with `prior` replays prior observations on every call (bounded by
  `max_prior_observations`). Long sessions should use `attribute_in_session`.
* HTTP/2 and TLS fingerprints are opaque strings computed elsewhere. This crate does not
  compute them.
