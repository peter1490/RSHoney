# Module `detection` (docs/05 §2.7, docs/06 §10)

Alerts, suppressions and signed webhooks (unchanged), plus the detection content that used to be
stubs: alert rules in the `rsh-alert` format with back-tests, notification routes, maintenance
windows, known scanners, and Sigma / Suricata / YARA rule drafts that are tested and exported.
Status: `complete`.

## Operations added

| Operation | Route | Permission | Notes |
|---|---|---|---|
| `listAlertRules` `createAlertRule` `getAlertRule` `replaceAlertRule` `deleteAlertRule` | `/api/v1/detection/rules[/{id}]` | read `data.read`, write `detection.write` | Body is an `rsh-alert` rule (`id`, `version`, `when`, `threshold`, `sequence`, `absence`, `first_seen`, `dedup`, `exclusive`, `auto_close`, `renotify`…). Checked by the `RuleValidator` port (422 with every problem). A logic change needs a version bump; versions never decrease. `If-Match` on replace/delete. |
| `backtestAlertRule` | `POST /api/v1/detection/rules/{id}/backtest` | `detection.write` | Body `{from?, to?}` (default last 7 days, at most 31). 202 with a job (`JobView`). |
| `listNotificationRoutes` … `deleteNotificationRoute` | `/api/v1/detection/routes[/{id}]` | `data.read` / `detection.write` | Fields of an `rsh-alert` destination (`min_severity`, `notify_on`, `rules`, `exclude_rules`, `enabled`) plus `channel` and an optional `integration`. |
| `listMaintenanceWindows` … `deleteMaintenanceWindow` | `/api/v1/detection/maintenance-windows[/{id}]` | `data.read` / `detection.write` | `rsh-alert` maintenance spec; one window ≤ 7 days, a series ≤ 366 days. |
| `listKnownScanners` `addKnownScanner` … | `/api/v1/detection/known-scanners[/{id}]` | `data.read` / `detection.write` | Networks no broader than /16 (IPv4) or /32 (IPv6), `https` reference without credentials. Also the default allow-list of `block_source` (sessions). |
| `listRuleDrafts` `draftRule` `getRuleDraft` `replaceRuleDraft` `deleteRuleDraft` | `/api/v1/detection/drafts[/{id}]` | `data.read` / `detection.write` | Structured drafts (`DraftSpec`: format, conditions on a closed field list, severity, ATT&CK ids). Conditions are derived from `source.session` when omitted. The view carries the rendered rule. |
| `testRuleDraft` | `POST …/drafts/{id}/test` | `detection.write` | `If-Match`. 202 job: true positives on the source cluster, false positives elsewhere. A pass marks the draft `tested` for that definition revision. |
| `exportRuleDraft` | `POST …/drafts/{id}/export` | `detection.write` | `If-Match`. `conflict` unless the current definition passed its test. The rendered text is re-checked, then written through `RuleRepository`. |
| `getDetectionJob` | `GET /api/v1/detection/jobs/{id}` | `data.read` | Test, export and back-test jobs. |

## Safety: rule generation (`render.rs`)

Rules are generated only from the structured fields, never from free text. Every attacker value
is escaped for its language: Sigma values are YAML double-quoted scalars (non-printable bytes
`\xNN`, wildcards `* ? \` escaped), Suricata `content` uses `|XX|` for `" ; \ |` and every
non-printable byte, `msg` is reduced to printable ASCII, YARA strings use `\xNN`. Each format
has a structural checker (`well_formed`) run before export: one rule, one `sid`, one
`condition`, printable ASCII only. A field a format cannot express is refused (422).
Tests: `tests/mod_detection.rs` (`hostile_values_stay_inside_their_quotes`, proptest
`hostile_drafts_never_fail_inside_and_always_render_well_formed`).

## Ports (in-memory default → crate that should implement it)

| Port | Default | Production |
|---|---|---|
| `dyn RuleValidator` | `EngineRuleValidator` (`rsh_alert::RulePack::from_value` on a one-rule pack, plus the structural template and list checks); `StructuralRuleValidator` remains | — |
| `dyn RuleTester` (drafts, back-tests) | `MemoryRuleTester` over `SessionStore` (≤ 5000 sessions, documented operators; others marked `approximate`) | `rsh-alert` `backtest` / `backtest_ndjson`; draft tests by the detection-content stage of `rsh-workers` running the real engines in the lab |
| `dyn RuleRepository` | `MemoryRuleRepository` (keeps files) | rule repository writer (git or object store) fed to SIEM/IDS by `rsh-publish` |
| `Repository<DetectionJob>`, `Repository<DraftRecord>`, `Repository<Stored<AlertRule…>>` | memory | `rsh-store` |

## Assumed, not verified against a real system

Sigma field names are the RSHoney event schema's (`url.original`, `user_agent.original`…) with
`logsource: product rshoney`; Suricata sticky buffers (`http.uri`, `http.method`,
`http.user_agent`, `http.host`, `http.request_body`, `file.data`) and `sid` range from
9 000 000; YARA `rshoney_draft` tag. The renderers were not run through `sigma-cli`,
`suricata -T` or `yarac`.

## Gaps

- Draft tests in memory cannot see bodies or files (YARA, `http.request_body`): they never pass
  until the lab tester implements the port.
- Jobs complete synchronously in memory; the `Pending` path is typed but untested.
- `DetectionJob` identifiers are `DetectionJobId` (`djb_`, in `src/ids.rs`).
