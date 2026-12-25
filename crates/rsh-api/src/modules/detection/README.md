# Module `detection` (docs/05 §2.7, docs/06 §10)

Alerts, suppressions and signed webhooks (unchanged), plus the detection content that used to be
stubs: alert rules in the `rsh-alert` format with back-tests, notification routes, maintenance
windows, known scanners, and Sigma / Suricata / YARA rule drafts that are tested and exported.
Status: `complete`.

## Operations added

| Operation | Route | Permission | Notes |
|---|---|---|---|
| `listAlertRules` `createAlertRule` `getAlertRule` `replaceAlertRule` `deleteAlertRule` | `/api/v1/detection/rules[/{id}]` | read `data.read`, write `detection.write` | Body is an `rsh-alert` rule (`id`, `version`, `when`, `threshold`, `sequence`, `absence`, `first_seen`, `dedup`, `exclusive`, `auto_close`, `renotify`…). Checked by the `RuleValidator` port (422 with every problem). A logic change needs a version bump; versions never decrease. `If-Match` on replace/delete. |
| `backtestAlertRule` | `POST /api/v1/detection/rules/{id}/backtest` | `detection.write` | Body `{from?, to?}` (default last 7 days, at most 31). 202 with a job (`JobView`), `queued` on a store deployment (see Back-tests). |
| `listNotificationRoutes` … `deleteNotificationRoute` | `/api/v1/detection/routes[/{id}]` | `data.read` / `detection.write` | Fields of an `rsh-alert` destination (`min_severity`, `notify_on`, `rules`, `exclude_rules`, `enabled`) plus `channel`. Delivered by the workers' destination of the same `name`; `integration` is refused. |
| `listMaintenanceWindows` … `deleteMaintenanceWindow` | `/api/v1/detection/maintenance-windows[/{id}]` | `data.read` / `detection.write` | `rsh-alert` maintenance spec; one window ≤ 7 days, a series ≤ 366 days. |
| `listKnownScanners` `addKnownScanner` … | `/api/v1/detection/known-scanners[/{id}]` | `data.read` / `detection.write` | Networks no broader than /16 (IPv4) or /32 (IPv6), `https` reference without credentials; stored as `address/prefix`, at most 10,000 entries. Also the default allow-list of `block_source` (sessions). |
| `listRuleDrafts` `draftRule` `getRuleDraft` `replaceRuleDraft` `deleteRuleDraft` | `/api/v1/detection/drafts[/{id}]` | `data.read` / `detection.write` | Structured drafts (`DraftSpec`: format, conditions on a closed field list, severity, ATT&CK ids). Conditions are derived from `source.session` when omitted. The view carries the rendered rule. |
| `testRuleDraft` | `POST …/drafts/{id}/test` | `detection.write` | `If-Match`. 202 job: true positives on the source cluster, false positives elsewhere. A pass marks the draft `tested` for that definition revision. |
| `exportRuleDraft` | `POST …/drafts/{id}/export` | `detection.write` | `If-Match`. `conflict` unless the current definition passed its test. The rendered text is re-checked, then written through `RuleRepository`; `not_configured` without one. |
| `getDetectionJob` | `GET /api/v1/detection/jobs/{id}` | `data.read` | Test, export and back-test jobs. |

`listAlertRules` filters `exclusive` against both forms of the field (`exclusive_group` against the
object form only). Routes, windows, suppressions and known scanners carry `enforced`: the running
engines have confirmed, by a read begun after the record's last write, that they run what the
store holds (`LoadedAlertConfig::includes`; the API's write time is compared with the worker's
read time, so the two hosts' clocks have to agree), and the record can have an effect (a suppression enabled and not
expired; a route disabled, or with a destination the engines have; a scanner not expired, readable
and not named in `lists_refused`). `false` while nothing can say.

## Back-tests (`backtest.rs`)

`QueuedRuleTester` (installed by `StoreBackend::install_engines`) records a queued job and a
`BacktestRun`; `BacktestScheduler` (the binary runs it every 5 s; several processes may) claims
the run with a 15-minute lease, streams the stored events of `[from, to)` oldest first from a
`BacktestSource` and replays them through `rsh_alert::backtest` with a one-rule pack. A job whose
events cannot be read is tried 3 times, then `failed` without the store's error text.

The result says what was scanned: `events_scanned`, `from`/`to`, `first_event`/`last_event`,
`unreadable`, `truncated` (at most 100 000 events), `matches`, `firings`, `alerts_opened`,
`sessions_matched` and `samples`, `absent_fields` (fields the rule reads that no event read
carries) and `caveats`. Not evaluated, and said so in `caveats`: the documents the alert stage
derives at detection time (session, finding and link records, the `rshoney.source` block and the
credential directory fields), and the engine's mutes, maintenance windows and suppression lists.
An `absence` rule is judged only up to the last event read, not to the end of the window (the
engine's replay has no end time to run its clock to): `caveats` says so.

## Exports (`export.rs`)

`DirectoryRuleRepository` writes `<format>/<draft>.<ext>` under `[detection] rule_export_dir`
(`RSH_API_RULE_EXPORT_DIR`; an existing, writable directory, checked at start), by rename so no
reader sees half a file. The receipt's `location` is relative to that directory and `revision` is
the SHA-256 of the text. History is the directory owner's (for example a Git checkout); nothing
here commits or pushes.

## Safety: rule generation (`render.rs`)

Rules are generated only from the structured fields, never from free text. Every attacker value
is escaped for its language: Sigma values are YAML double-quoted scalars (non-printable bytes
`\xNN`, wildcards `* ? \` escaped), Suricata `content` uses `|XX|` for `" ; \ |` and every
non-printable byte, `msg` is reduced to printable ASCII, YARA strings use `\xNN`. Each format
has a structural checker (`well_formed`) run before export: one rule, one `sid`, one
`condition`, printable ASCII only. A field a format cannot express is refused (422).
Suricata normalises the `http.host` buffer to lower case and refuses capitals and `nocase` for
it ([HTTP keywords](https://docs.suricata.io/en/latest/rules/http-keywords.html)): its content
is written in lower case without `nocase`, and the draft's session test ignores case there.
Export follows no symbolic link below the export directory: it refuses and writes nothing.
Tests: `tests/it/mod_detection.rs` (`hostile_values_stay_inside_their_quotes`, proptest
`hostile_drafts_never_fail_inside_and_always_render_well_formed`), `tests/it/rules_lint.rs`.

## Ports (in-memory default → crate that should implement it)

| Port | Default | Production |
|---|---|---|
| `dyn RuleValidator` | `EngineRuleValidator` (`rsh_alert::RulePack::from_value` on a one-rule pack, plus the structural template and list checks); `StructuralRuleValidator` remains | — |
| `dyn RuleTester` (drafts, back-tests) | `MemoryRuleTester` over `SessionStore` (≤ 5000 sessions, `when` only, documented operators; others marked `approximate`) | `backtest::QueuedRuleTester`: drafts as the memory tester (over the stored sessions), back-tests queued |
| `backtest::BacktestSource` | none | `backtest::EventStoreSource` |
| `dyn RuleRepository` | `MemoryRuleRepository` (keeps files) | `export::DirectoryRuleRepository` |
| `live::LiveAlertConfig` | `MemoryLiveAlertConfig` (applies nothing) | `backend::alert_config::ReportedAlertConfig` (the workers' reports; crate README, "Nothing succeeds on a stand-in") |
| `Repository<DetectionJob>`, `Repository<DraftRecord>`, `Repository<Stored<AlertRule…>>` | memory | `rsh-store` |

## Assumed, not verified against a real system

Sigma field names are the RSHoney event schema's (`url.original`, `user_agent.original`…) with
`logsource: product rshoney`; Suricata sticky buffers (`http.uri`, `http.method`,
`http.user_agent`, `http.host`, `http.request_body`, `file.data`) and `sid` range from
9 000 000; YARA `rshoney_draft` tag.

`tests/it/rules_lint.rs` gives the rules of every single condition each format can express (and
of two combinations) to `suricata -T` (Suricata 8.0.9, image `jasonish/suricata:8.0`) and to
`yara` (4.2.3, image `blacktop/yara:latest`), each in a container without network; it is
skipped, saying so, without Docker or the image. That shows the tools load the rules, not that
they match the traffic. Other versions were not tried, and Sigma rules were not run through
`sigma-cli` or any backend.

## Gaps

- Draft tests evaluate the draft's conditions over stored sessions, not with the Sigma, Suricata
  or YARA engines; they cannot see bodies or files (YARA, `http.request_body`), so such drafts
  never pass.
- A back-test does not rebuild the alert stage's view (above); `rsh-workers` keeps that code
  private. One back-test runs at a time per process.
- No export to a bucket.
- `DetectionJob` identifiers are `DetectionJobId` (`djb_`, in `src/ids.rs`).
