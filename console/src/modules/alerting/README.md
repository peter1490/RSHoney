# alerting

Detection & alerting (docs/05 §2.12, API module `detection`): the alert queue and its triage, alert
rules with back-tests, routing (notification routes, webhooks, suppressions, known scanners,
maintenance windows) and the detection-content factory (W7: rule drafts, tests, exports).

## Pages

| Path                                    | Page                                                                                                                                                                                                                                                                                                                                                                  |
| --------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/alerting?q=&status=&min=`             | Alert queue: status (open by default), "severity at least" and the query bar, sort in the URL (`alerts.sort`). Alerts on internal decoys are marked (fleet `listDecoys`) and a preset filters on them (W3). Selection: acknowledge (a lost answer is counted as unknown, not as refused, and the queue is read again).                                                |
| `/alerting/alerts/:id`                  | One alert: the meaning of its severity (§6 table), the internal-decoy call-out (W3, fleet `getDecoy`), the exposure call-out (W1: the first session's vulnerabilities through exploits `getExposure`, with what the sources could not tell), evidence links, acknowledge, assign, link to a case (or open one with it), close (confirmation with reason and comment). |
| `/alerting/rules?q=&new=1`              | Alert rules, sort in the URL (`alert-rules.sort`); `new=1` opens the creation dialog.                                                                                                                                                                                                                                                                                 |
| `/alerting/rules/:id`                   | One rule: definition, logic (JSON tree), edit (If-Match; the logic is edited as JSON, parsed and checked against the logic keys, never evaluated), delete (confirmation), back-test over at most 31 days followed through its job (`getDetectionJob`).                                                                                                                |
| `/alerting/routing?tab=&q=&edit=&new=1` | Tabs: notification routes, webhooks (administrators only; the signing secret is shown once at creation or rotation, never cached; rotate and "send test" ask first and the test shows the signed delivery), suppressions, known scanners, maintenance windows. Each: list, create, edit (If-Match), delete (confirmation).                                            |
| `/alerting/drafts?q=&new=1&from=<ses>`  | Rule drafts; `from=<session>` opens "Draft a detection rule" from that session (conditions derived by the API when none are given), or from a payload cluster of sessions.                                                                                                                                                                                            |
| `/alerting/drafts/:id`                  | One draft: the rendered rule (copy), conditions, source and cluster, last test (true and false positives, samples), export receipt. Edit (If-Match), Test (202 job), Export (only a passing current definition; confirmation: it leaves RSHoney), Delete (confirmation).                                                                                              |
| `/alerting/deliveries`                  | Webhook and notification deliveries, dead letters by default (`show` in the URL). "Send again" and "Drop" on a dead one, both asked first.                                                                                                                                                                                                                            |

Routes carry an optional rate limit (`rate_limit`: at most so many per window, then digested or
dropped, a severity exempt) and digest (`digest`: release after, a severity sent at once, items
per digest); windows an optional severity cap (`max_severity`, "Held back") and calendar
recurrence (`calendar`: local start, duration, weekdays, occurrence in the month, days, months,
UTC offset; with a calendar, "Repeat every" and "Until" are cleared). Both are in the forms
(`schedule.tsx`; existing values kept on edit, field errors at the field, e.g. `rate_limit.per`)
and as list columns ("Rate limit", "Digest", "Repeats", "Held back").

Links (`src/app/paths.ts`): `paths.alerting`, `alertsQuery(q)`, `alert(id)`, `alertRules`,
`alertRule(id)`, `newAlertRule`, `alertRouting(tab?)`, `ruleDrafts`, `ruleDraft(id)`,
`ruleDraftFromSession(sessionId)`, `case(id)`, `casesWithItem('alert', id)` (the cases module's
`attach=` link).

A rule whose revision the engine has not reported running (`enforced` false) reads "Enabled, not
running" (state) and "Revision not running" (engine) in the list and on its page: an earlier
revision may still run. `report.ready` is one of the webhook events.

When the engines refuse the console's configuration (`refused`, the same on every record), one
banner says why on the rules and routing pages, whatever the query shows: they keep the last
configuration they took, so what was added or enabled since may not run, and what was disabled or
deleted since may still act. A write accepted meanwhile says it is not in force. A row reads
"Enabled (stored)" or "Disabled (stored)", except a rule whose revision the engine reports it runs.

An enabled route names a destination the workers deliver to, of a kind that carries it; anything
else is refused, as is a name another route has. A disabled route reads "Disabled: destination
silenced". A saved route that silences every destination shows the server's warning until it is
closed.

Access: reads need `data.read`; triage needs `cases.write`; rules, routes, suppressions, scanners,
windows and drafts need `detection.write`; webhooks need `admin.manage`. A control the caller cannot
use is disabled with the reason. None of these is a two-person change, so no approval is filed.

## Alerts as evidence of a case

- An alert with `sessions_cut` says how many sessions are listed of `sessions_total` (a lower
  bound), and that a case keeps them all only when the alert is grouped by source address or
  decoy.
- After linking, `evidence_sessions` says how many the case keeps, and warns when that is not
  all of them.
- Moving an alert out of a case that is on hold, or closed inside its legal period, answers
  409: the server's text is shown. A link that failed although it may have been stored reads
  the alert again.

## Operations used

All 50 of `detection`: `listAlerts`, `getAlert`, `acknowledgeAlert`, `assignAlert`,
`linkAlertToCase`, `closeAlert`; `listAlertRules`, `getAlertRule`, `createAlertRule`,
`replaceAlertRule`, `deleteAlertRule`, `backtestAlertRule`, `getDetectionJob`;
`list/get/create/replace/deleteNotificationRoute`; `list/get/create/replace/deleteWebhook`,
`rotateWebhookSecret`, `testWebhook`; `list/get/create/replace/deleteSuppression`;
`listKnownScanners`, `getKnownScanner`, `addKnownScanner`, `replaceKnownScanner`,
`deleteKnownScanner`; `list/get/create/replace/deleteMaintenanceWindow`; `listRuleDrafts`,
`getRuleDraft`, `draftRule`, `replaceRuleDraft`, `deleteRuleDraft`, `testRuleDraft`,
`exportRuleDraft`; `listDeliveries`, `retryDelivery`, `discardDelivery`. Read from other modules: `getSession`, `getExposure`, `getDecoy`, `listDecoys`,
`listCases`, `getListFields`.

## Illustrative

`mock.ts` and `mockContent.ts` are UNVERIFIED — not captured from a reference system. Alerts are
raised on the world's sessions (internal decoys → critical, exploit attempts → high or medium,
credential attacks → medium, research scanners → informational and suppressed, one hostile title);
transitions, validation and field errors follow `crates/rsh-api/src/modules/detection`. Rule ids,
titles and logic are examples, not a shipped rule set. Rendered Sigma, Suricata and YARA texts are
shapes for the page, not rules to deploy. Jobs complete on their first read. Webhook signatures use a
fake digest. A linked case id is checked against the contract pattern only (the cases mock is
another module's).

## Gaps

- The mock seeds its deliveries; what a real queue keeps and for how long is the server's.
- `AlertView` carries no exposure correlation (W1) nor the decoy's exposure class (W3): the pages
  join them from the exploits and fleet modules (one `getExposure` per vulnerability, at most 3).
- The suppression lifetime (90 days), back-test window (31 days) and webhook limits are API
  configuration, not in the contract; the forms repeat them as hints.
- No alert history or comments: the contract has none beyond the close comment.
- Durations (`1h`, `15m`) and calendar ranges are checked by the API, not by the form (only whole
  numbers are checked locally); the mock does not apply rate limits, digests or calendars.
- `ConfirmDialog`, `GatedButton` and `LoadMore` moved to `src/components/`. `JobStatus` stays: it
  reads detection jobs (`getDetectionJob`) and shows their detection-specific outcomes.
