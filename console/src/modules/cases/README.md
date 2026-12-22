# Cases (console module)

Investigation cases (docs/05 §2.13; W1, W3) on the `cases` API module.

## Pages

| Route        | Page        | What it does                                                                                                                                                                                                                                                                                                                                 |
| ------------ | ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/cases`     | `CasesPage` | Cases with state filter (`status`), API filter (`q`) and sort in the URL, API export (CSV, JSON lines), "Open a case". With `attach=<kind>:<ref>` it offers to open a case with that item or to attach it to an existing one.                                                                                                                |
| `/cases/:id` | `CasePage`  | Header (state, severity, assignee, case-tool key); "Change" (`If-Match`, 412 reloads and keeps the form); "Synchronise with the case tool" (confirmed, shows what was taken from the tool); "Export evidence" (reason, redaction). Tabs `items` (attached objects, attach form, notes), `timeline`, `evidence` (`tab`, `export` in the URL). |

## Operations

All ten are used: `listCases`, `createCase`, `getCase`, `updateCase`, `addCaseItem`,
`holdCase`, `exportCaseEvidence`, `listCaseEvidenceExports`, `getCaseEvidenceExport`,
`syncCase`. Package files are saved through `downloadObject` (attachment, never opened). A
release of a hold is filed as an admin change (`requestAdminChange`, kind
`legal_hold_release`) and decided on `/admin/changes/:id`.

## Legal hold and kept evidence

- The case page shows the hold and, in words, how long the case keeps its evidence (open, on
  hold, inside or past its `retain_until`, or closed before a date was recorded). The list
  marks held cases.
- A hold shows only when `getCase` says so. After a `holdCase` that did not confirm, the case
  is read again and the dialog says what that read shows: a 503 may or may not have recorded
  the hold, and a request with no answer may still be running.
- A held case stays shown as held while a release waits, and if the release fails.
- A change that may have been made although it failed (`updateCase`, `addCaseItem`) reads the
  cases again.

## Items

- An alert item with `sessions_total` says that the alert lists only some of its sessions; after
  attaching an alert, `evidence_sessions` says how many the case keeps and whether that is all.
- An artifact is named by its SHA-256 or an `art_…` identifier; one that no stored event names is
  refused with the server's text.

## Links in and out

Links (`src/app/paths.ts`): `paths.cases`, `case(id, tab?)`, `caseEvidenceExport(id, exportId)`,
`casesWithItem(kind, ref)` (other modules: "add to a case"), `caseWithItem(id, kind, ref)`;
`parseAttach` reads `attach=`.
Items link to sessions and artifacts (`EntityLink`), alerts to their alert page, token trips to
the trip list filtered on that trip. The external case-tool URL is shown as text with a copy button, never as a link.

## Illustrative (mock)

`mock.ts` seeds 28 cases from the world (its sessions, artifacts, token trips), with hostile
titles, descriptions and notes (`HOSTILE`), cases linked to an example case tool
(`cases.example`) whose remote state changed, and a ready evidence export. Validation mirrors
`crates/rsh-api/src/modules/cases`. Evidence exports go queued → ready on the next read.

## Gaps

- The number on the evidence tab comes from the timeline (`evidence_exported` entries), the list
  under it from `listCaseEvidenceExports`. A truncated timeline can make them differ.
- `alr_` alerts: any well-formed identifier is accepted by the mock (the real API checks them).
- Package files are registered in the mock's object store (`ctx.objects`) when an export is
  built, so the shared `downloadObject` handler serves them (`src/api/mock/objects.test.ts`).
- The list is not tied to the global time range.
