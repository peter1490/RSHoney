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
     shapes labelled with the template at stage `check`, and with its vulnerability when the
     request shows the check itself.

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
v10.5.4, the release `lab/tools` pins (MIT): of 14 632 templates read, **7 458 (51.0 %)** are
indexed, with 11 409 HTTP and 187 network shapes.

| block | templates | indexed |
|---|---|---|
| `http` | 12 500 | 7 336 (58.7 %) |
| `network` / `tcp` | 302 | 117 (38.7 %) |
| `javascript` | 199 | 17 (8.5 %) |
| `headless` | 224 | 11 (4.9 %) |
| `code` | 961 | 10 (1.0 %) |
| `ssl` | 42 | 1 |
| `dns`, `file`, `websocket`, `workflow` | 34, 448, 1, 207 | 0 |

The largest reasons for the rest: 2 764 HTTP templates send only generic requests (what tells
them apart is the response matcher, which a request does not show); 1 229 send nothing that
identifies them (logins with ordinary values, common paths); 909 are self-contained checks of
a third-party host; `code`, `file` and `workflow` blocks send no request that could be
matched. No template text is in the repository except the unchanged MIT templates of
`tests/fixtures/captured-nuclei-3.11.1` (8), `captured-logins` (25), `captured-product-logins`
(14) and `captured-wordpress-session` (11), with their licence.

### Scanner templates: how often a label is right

`cargo run --release --example template_eval -- <templates> <labelled.jsonl> [<other.jsonl>…]`.
The labelled requests are those nuclei 3.11.1 sent when run one template at a time:
`capture/nuclei_debug.py` reads which template sent what from `-debug-req`, and
`capture/wire_join.py` puts those labels on the bytes of the pcap (the printed request is not
always what was sent: it showed empty bodies for requests that had one). A label counts as
right when that template sent a request with the same method, target and body.

A label has one of four confidences (see "What names a vulnerability" below): its request
shows nothing of its template's check and no vulnerability is named (0.3); only the URL
matched (at most 0.5); a header or body of the template's matched, or the check is one fetch
that is all there is to it (0.7); a value of the template's own matched (0.9).

| | set A: every HTTP template | set B: CVE and vulnerability templates, a separate run |
|---|---|---|
| requests (of indexed templates) | 33 985 (17 120) | 8 780 (7 710) |
| sender among the labels, of the requests of indexed templates | 14 217 (83.0 %) | 6 449 (83.6 %) |
| the same, of all requests | 41.8 % | 73.4 % |
| sender among the labels, by template | 5 615 of 6 377 (88.1 %) | 3 684 of 4 375 (84.2 %) |
| labels that are right | 15 001 of 15 314 (98.0 %) | 6 670 of 6 917 (96.4 %) |
| right at 0.3 (no vulnerability) | 2 422 of 2 516 (96.3 %) | 1 067 of 1 126 (94.8 %) |
| right at 0.5 (URL alone) | 1 219 of 1 342 (90.8 %) | 154 of 300 (51.3 %) |
| right at 0.7 / 0.9 | 99.2 % / 99.1 % | 99.4 % / 98.7 % |
| labels naming a vulnerability that are right | 4 242 of 4 267 (99.4 %) | 4 558 of 4 579 (99.5 %) |
| requests of templates with a CVE: sender among the labels | 5 047 of 6 054 (83.4 %) | 5 374 of 6 379 (84.2 %) |
| the same requests: their CVE named | 4 200 (69.4 %) | 4 521 (70.9 %) |
| requests of unindexed templates that got a label | 89 of 16 865 | 26 of 1 070 |

**"Their CVE named" is below "sender among the labels" because a vulnerability is named only
on evidence of the check.** A check whose request is a login, a form any browser can send or
a page other checks fetch too is still labelled with its template, at 0.3 and without the
CVE. The reader before this rule (2026-12-24, same set A) named the CVE on 5 330 of 6 075
such requests, and also a CVE on 128 of 450 password guesses on product login forms (Confluence,
FortiOS, Jenkins, Spring, Zabbix, GlobalProtect and Joomla checks), on 21 of 1 593 requests
of a browser using WordPress and on 60 requests of other scanners.

**The share of all requests on set A is low, and one template is the reason for most of it:**
`header-command-injection` sends 7 550 requests that carry nothing of their own but header
names from a word list in the query, and is not indexed; `cache-poisoning-fuzz` (5 837
requests) is not either.

**Requests of indexed templates that no shape of theirs matches.** With the two choosing
rules off (`min_specificity` 0, no cap on labels) 4 818 of 24 732 requests of set A still get
no label of their sender (the index built without the cap holds 8 400 templates). The largest
groups: `header-command-injection` (2 372), `zip-backup-files` (373), `tongda-auth-bypass`
(100). Known causes among them are path lists past `max_shapes_per_template` (64 shapes per
template) and host or base-URL placeholders inside a payload item.

**Other clients.** Every recorded run of a client that is not nuclei: the runs of the rig,
the login runs of `capture/logins.sh`, hydra against the login forms of products
(`capture/logins.sh products`) and a browser using a WordPress site (`capture/wordpress.sh`).
Any template label on them is wrong, or at best says which page was asked for.

| client | requests | labelled | naming a CVE | distinct templates |
|---|---|---|---|---|
| Nikto | 7 013 | 114 | 4 | 78 |
| WhatWeb | 854 | 43 | 0 | 36 |
| nmap (`-sV`, `http-enum`, `http-form-brute`) | 2 374 | 38 | 3 | 27 |
| WPScan | 2 470 | 35 | 0 | 12 |
| ffuf | 72 | 2 | 0 | 2 |
| curl, wget, python-requests, Go, Chromium, Firefox, urllib, sqlmap, hydra, masscan, zgrab2 and the other login sprays | 518 | 0 | 0 | 0 |
| hydra on product login forms | 450 | 49 | 0 | 6 |
| headless Chrome using WordPress | 1 593 | 5 | 0 | 2 |
| total | 15 344 | 286 | 7 | |

Of the seven that name a CVE, three read `/etc/passwd` by an absolute path
(`/index.php?download=`, `/uir//etc/passwd` twice), one includes a remote file, and three
fetch what a check of one request fetches (`anything.snp`, `rwservlet/showenv`,
`cgi-bin/config.exp`). Most of the 232 labelled requests of the rig (the first six rows) ask
for exactly a target a template asks for, or for that path under a longer base path: a
scanner asking for `/clientaccesspolicy.xml` is told apart from the check that asks for it
only by what comes before and after, which one request does not show. A browser that fetches
such a path gets the same label. The 54 labels on the product logins
and on WordPress are of login and panel pages, of a default login whose user and password are
both on the template's lists, of an `admin-ajax.php?action=…` whose value the template
computes, and of the saving of a post (`jetpack-stored-xss`), none of them with a
vulnerability.

**What names a template** (`TemplateIndexBuilder::build`, with the whole corpus at hand):

* a target holding a word that at most `max_labels` (5) templates use, or a half-encoded dot
  segment (`.%2e`), or, when no part of its path is unknown, at least `long_path_literal` (16)
  letters and digits (percent-decoded, so an escaped dot or slash counts nothing), when at
  most that many templates send it;
* a header or body value with such a word of at least `min_identifying_value` (5) letters
  and digits. Field names (`username=`, `"password":`, XML tags) and words a placeholder may
  continue do not count;
* an `X-` header with a constant in its value and a name that at most `max_labels` templates
  set;
* a request that carries an exploit (`payload_marks`: `'`, `<`, `${`, `../` and the like)
  and whose words together are those of at most `max_labels` templates.

A request that sends a password and no exploit identifies its template only by a password of
the template's own. In a template that logs in, a page that is only fetched is not indexed,
nor anywhere is a fetch of a file under a random name. A shape with none of the above is
dropped, and a template without any shape left is not indexed and is reported. A request gets
the label when it carries an identifying value, or when its target identifies the template and
everything else the template sends is there. A generic header (`generic_headers`) is required
only when few templates set that value or it holds an exploit. A leading `{{BaseURL}}` stands
for a base path only: it never covers a `..` segment (nor `..;`), a NUL or an empty segment,
escaped or not.

**What names a vulnerability**: an exploit in the request; or, for a template that sends no
exploit, an identifying value of a header or the body; or the request of a check that is
nothing but that fetch. Such a check is one `GET` or `HEAD` with no body and no header of its
own, in a template that neither logs in nor goes on with a script or another protocol, whose
response matchers compare no version (`compare_versions`), for a page no other indexed
template asks for (`…/config.backup.json`). Everything else is named by its template, without
the CVE (`probe_confidence`).

**A traversal to a well-known file names no vulnerability and no product**, whatever its depth
or escaping, when it is all the check sends: a `..` segment and `etc/passwd`, `etc/shadow`,
`etc/hosts`, `etc/group`, `win.ini`, `boot.ini`, `proc/self/environ` or `WEB-INF/web.xml`,
with no header value of the template's own and no other word that at most `max_labels`
templates use. A half-encoded segment (`.%2e`, as in CVE-2021-41773) is excepted when the
request writes one too. The form `%%32%65%%32%65` (CVE-2021-42013) is not read as a dot
segment and still names its CVE. `tests/traversal.rs` sweeps depths 1 to 17.

The one-fetch exception has a cost: a page that is itself the exposure is
named for whoever opens it (`GET /playground`, CVE-2026-40293, in the recorded page loads of
the reviewers of this crate).

**Confidence.** In equal numbers of requests of both kinds (set A with the 15 344 requests
above) a label is right: 91 % of the time at 0.3, 74 % at 0.5, 95 % at 0.7 and 99 % at 0.9.
On set B alone the URL-only labels (0.5) are right 51 % of the time. The defaults are 0.3
(`probe_confidence`), 0.5 (`url_confidence`), 0.7 (`base_confidence`) and 0.9 (`marker_bonus`
added, `max_confidence`). The upper two are below the measured rates because on a decoy other
clients are far more common than nuclei: 99 % at equal numbers is 0.9 at about ten requests
of other clients for each of nuclei's, and 95 % is 0.7 at about eight. The lower two say
that the label is weak more than how often it is right.

**How the thresholds were chosen.** `min_specificity` and `max_labels`, on set A
(`MIN_SPECIFICITY=… MAX_LABELS=… template_eval …`); `max_labels` also sets how rare a word
must be, so it changes what is indexed. Measured with the reader as it is, "other" being the
13 301 requests of the rig:

| `min_specificity` | `max_labels` | templates indexed | sender among the labels (of their requests) | labels that are right | labels naming a CVE that are right | other requests labelled / naming a CVE |
|---|---|---|---|---|---|---|
| 0 | unlimited | 8 400 | 80.5 % | 70.2 % | 91.6 % | 633 / 76 |
| 0.9 | unlimited | 8 400 | 80.4 % | 90.2 % | 99.1 % | 633 / 70 |
| 0 | 5 | 7 458 | 83.2 % | 95.9 % | 99.1 % | 232 / 7 |
| **0.9** | **5** | **7 458** | **83.0 %** | **98.0 %** | **99.4 %** | **232 / 7** |
| 0.9 | 10 | 7 604 | 79.4 % | 98.1 % | 99.4 % | 272 / 16 |
| 0.7 | 5 | 7 458 | 83.1 % | 97.5 % | 99.3 % | 232 / 7 |

`long_path_literal` (16) was chosen on set B with the runs of the other clients, before its
letters were counted percent-decoded; it was not chosen again. Set B's
templates are among set A's: the sets measure how well the reader reproduces what the engine
sends, and the choices were not checked on templates of another release. `payload_marks`,
`credential_fields`, `url_confidence` and `probe_confidence` were set on the same recordings.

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
| the constructs the reader expands (helpers, raw lines and bodies, query form, payload lists, headers) | 128 requests of nuclei 3.11.1 from templates written for it | `tests/captured_reader.rs` |
| no template label on ordinary logins and password guessing | 47 requests of hydra, ffuf, nmap, curl and python-requests | `tests/captured_logins.rs` |
| no vulnerability named on password guessing at product login forms, or on a browser using WordPress | 240 requests of hydra, 135 of headless Chrome on the lab WordPress 7.2 | `tests/captured_logins.rs` |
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
  internet was measured: the confidence defaults rest on the clients of the table above. The
  product login forms did not exist: hydra guessed against a server that answers every
  request with the same page.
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
capture/logins.sh products        # hydra on the login forms of products (needs no Docker)
capture/wordpress.sh              # headless Chrome on the lab WordPress (needs lab/up.sh's image)
python3 -I capture/extract.py "$WORK/pcap" records.jsonl     # pcaps to records (needs tshark)
capture/suricata/run.sh <image> <rules> <out> <pcap>…         # EVE records of a pcap
capture/down.sh
```

It needs root (tcpdump on the Docker bridge), Docker, tshark, the tools installed on the host
(nmap, masscan, hydra, ffuf, sqlmap, Nikto, curl) and the variables at the top of
`capture/capture.sh`. `capture/wordpress.sh` needs Chrome or Chromium on the host (`CHROME`) and
the image, core and certificates that `lab/up.sh wordpress-7.2.0` prepares.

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
* A vulnerability is named only on what one request shows of the check ("What names a
  vulnerability"): 31 % of the requests of set A's indexed CVE templates do not get their CVE.
  An exploit that sits only in a password field and holds no mark is not seen. A detection or
  panel template still labels an ordinary page load (without a vulnerability), and a check
  that is one fetch of its own page names its vulnerability to whoever loads that page. Which
  check is such a fetch depends on the templates given: a page that only one of them asks for
  counts as its own.
* A check that is only a traversal to a well-known file is not told by its CVE, the product's
  own scanner included. A file read by an absolute path (`?download=/etc/passwd`) has no
  `..` and is judged by the ordinary rules, so it can name a CVE.
* The bare `/hsqldb%0a` probe of CVE-2020-5902 is too short to identify anything once
  counted percent-decoded, and so are some traversals of nuclei's generic LFI templates
  (`..%5c` and `%c0%ae` forms, which name no CVE).
* Ordinary API paths that another product also serves are named too: `GET /api/kernels` (the
  Jupyter API) reads as CVE-2025-2129 (Mage AI).
* A template target that starts with a scheme and a host placeholder
  (`http://{{Hostname}}/x`, `{{Scheme}}://…`) never matches the request the engine sends.
* A `pitchfork` payload list is matched value by value: a request with a user of one pair and
  a password of another is taken for the template's.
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
