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
  hands-on operator, targeted, or unknown. It works over caller-computed session features
  and CIDR / ASN / forward-confirmed reverse-DNS / user-agent lists, and returns the class,
  the deciding features and a confidence.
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
| classifier | `ClassifierConfig` (lists, thresholds) | `src/classify.rs` module docs |
| limits | `Limits` | SIGNATURES.md §9 |

Every configuration struct is serde-deserialisable with defaults and `deny_unknown_fields`.

## Verified vs. not verified

The crate ships **no real exploit or tool signatures** (rule R1). The only rules are the
fictional `tests/fixtures/illustrative-*.yaml` (ExampleGate, `CVE-2099-*`,
"Illustrative Scanner"), marked `UNVERIFIED — not captured from a reference system`.

Verified by tests: the language semantics (every operator, transform and field, error
messages and locations), obfuscation variants and near misses, sequences, windows, session
bounds, combination arithmetic, classifier decisions on synthetic sessions, throughput with
5 000 generated rules, and no-panic / bounded-time properties on arbitrary observations,
rule files, IDS records and templates.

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
  §4.5). None was measured.
* The classifier's feature definitions (adaptation events, organisation-specific names,
  branded share) are computed by the caller. Their extraction does not exist yet.

## Known gaps

* No real signatures, tool descriptors or calibrated confidences: these come from the lab
  pipeline and vuln packs.
* Template support covers `http` / `requests` (`path`, `raw`) and `network` / `tcp` inputs.
  DSL matchers, multi-step flows, `headless`, `dns`, `file`, `code` and fuzzing blocks are
  ignored. Wildcards are coarse (`{{…}}` → any bytes).
* Regex prefilter anchors come from prefix literals only. A regex whose literals are all in
  the middle (`.*foo`) is verified on every observation of its protocol (counted in
  `MatcherStats::unfiltered_units`).
* `SessionState` lives in the caller's memory. It is not serialisable yet, so it cannot
  survive a restart or move between nodes.
* `attribute` with `prior` replays prior observations on every call (bounded by
  `max_prior_observations`). Long sessions should use `attribute_in_session`.
* HTTP/2 and TLS fingerprints are opaque strings computed elsewhere. This crate does not
  compute them.
