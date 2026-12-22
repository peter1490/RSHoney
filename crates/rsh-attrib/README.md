# rsh-attrib

Attribution of decoy observations (docs/06 §4). Given one transaction a decoy saw, plus its
session, the crate answers: *which known exploit or scanner check is this, which stage
(check, trigger, payload delivery, execution, interactive), which tool, which ATT&CK
techniques, and what kind of source sent it.* Every answer comes with a confidence and
the evidence behind it. The crate favours precision and honest confidence over coverage.
When nothing is known it says nothing rather than guess.

It is a synchronous library with no I/O. Attribution itself does not allocate unboundedly,
has no lock and no `async`. Everything an attacker could influence is bounded by `Limits`.
The only file access is loading rule and template directories that the operator names.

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
| IDS records | EVE JSON lines | SIGNATURES.md §6, mapping `IdsMapping` |
| scanner templates | community YAML format | SIGNATURES.md §7, `TemplateConfig` |
| combination | `CombineConfig` (`max_uncertain_confidence`, `min_report_confidence`, `pack_route_confidence`) | SIGNATURES.md §8 |
| attributor | `AttributorConfig` (limits, combine, ids, `tool_min_confidence`, `stage_min_confidence`) | `src/attributor.rs` |
| classifier | `ClassifierConfig` (lists, thresholds, `weights: ClassifierWeights`, `runner_up_penalty`, `features: FeatureConfig`) | `src/classify.rs` module docs |
| feature extraction | `FeatureConfig` (`org_terms`, `org_domains`, `org_usernames`, `own_names`, `branded_decoys`, `branded_personas`, `interactive_protocols`, token and set bounds, `follow_up_window_ms`) | `src/features.rs` module docs |
| defaults | every default confidence, weight and threshold, by name | `rsh_attrib::defaults` |
| limits | `Limits` | SIGNATURES.md §9 |

Every configuration struct is serde-deserialisable with defaults and `deny_unknown_fields`.

## Verified vs. not verified

The crate ships **no real exploit or tool signatures** (rule R1). The only rules are the
fictional `tests/fixtures/illustrative-*.yaml` (ExampleGate, `CVE-2099-*`,
"Illustrative Scanner"), marked `UNVERIFIED — not captured from a reference system`.

Verified by tests: the language semantics (every operator, transform and field, error
messages and locations), obfuscation variants and near misses, sequences, windows, session
bounds, combination arithmetic, classifier decisions on synthetic sessions, and no-panic / bounded-time properties on arbitrary observations,
rule files, IDS records and templates. A throughput test with 5 000 generated rules
(`tests/bench.rs`) exists and is left out of the normal run.

**Not verified against a real system:**

* The EVE alert layout and the default metadata keys (`cve`, `mitre_technique_id`,
  `cve,…` references) were written from the format's public documentation. They were not
  captured from a running sensor.
* The scanner-template reader follows the community format as publicly documented. It was
  not run against the real template corpus, so the share of templates that yield a usable
  shape is unknown. The `generic_headers` list and the marker thresholds are judgement
  calls.
* Every confidence default (0.3 / 0.4 / 0.5 / 0.6 / 0.7, marker bonus, classifier weights
  and thresholds) is a starting point to be calibrated on labelled lab traffic (docs/06
  §4.5). None was measured. They are named constants in `rsh_attrib::defaults`, each the
  default of one documented configuration field.
* The feature definitions (adaptation = reuse of a token a response disclosed; organisation
  names = configured terms, domains and user names not disclosed by the decoy; interactive
  commands = commands on `interactive_protocols` or at the interactive stage; automatic
  follow-up = payload or execution stage within `follow_up_window_ms` of a trigger) are
  judgement calls, not measured on real sessions.

## Known gaps

* No real signatures, tool descriptors or calibrated confidences: these come from the lab
  pipeline and vuln packs.
* Template support covers `http` / `requests` (`path`, `raw`) and `network` / `tcp` inputs.
  DSL matchers, multi-step flows, `headless`, `dns`, `file`, `code` and fuzzing blocks are
  ignored. Wildcards are coarse (`{{…}}` → any bytes).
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
