# Cases (console module)

Investigation cases (docs/05 §2.13; W1, W3) on the `cases` API module.

## Pages

| Route        | Page        | What it does                                                                                                                                                                                                                                                                                                                                 |
| ------------ | ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/cases`     | `CasesPage` | Cases with state filter (`status`), API filter (`q`) and sort in the URL, API export (CSV, JSON lines), "Open a case". With `attach=<kind>:<ref>` it offers to open a case with that item or to attach it to an existing one.                                                                                                                |
| `/cases/:id` | `CasePage`  | Header (state, severity, assignee, case-tool key); "Change" (`If-Match`, 412 reloads and keeps the form); "Synchronise with the case tool" (confirmed, shows what was taken from the tool); "Export evidence" (reason, redaction). Tabs `items` (attached objects, attach form, notes), `timeline`, `evidence` (`tab`, `export` in the URL). |

## Operations

All eight are used: `listCases`, `createCase`, `getCase`, `updateCase`, `addCaseItem`,
`exportCaseEvidence`, `getCaseEvidenceExport`, `syncCase`. Package files are saved through
`downloadObject` (attachment, never opened). None declares `approval_required`.

## Links in and out

`casePaths` (`paths.ts`): `list`, `case(id, tab?)`, `evidenceExport(id, exportId)`,
`withItem(kind, ref)` (other modules: "add to a case"), `caseWithItem(id, kind, ref)`.
Items link to sessions and artifacts (`EntityLink`), alerts to the alerting page, token trips to
honeytokens. The external case-tool URL is shown as text with a copy button, never as a link.

## Illustrative (mock)

`mock.ts` seeds 28 cases from the world (its sessions, artifacts, token trips), with hostile
titles, descriptions and notes (`HOSTILE`), cases linked to an example case tool
(`cases.example`) whose remote state changed, and a ready evidence export. Validation mirrors
`crates/rsh-api/src/modules/cases`. Evidence exports go queued → ready on the next read.

## Gaps

- No list operation for evidence exports: the evidence tab derives them from the timeline
  (`evidence_exported` entries).
- `alr_` alerts: any well-formed identifier is accepted by the mock (the real API checks them);
  there is no per-alert console path, so alert items link to the alerting page.
- Package files: the sessions mock answers `downloadObject` for world recordings only, so
  downloads of package files fail in the mock (the call itself is tested).
- The list is not tied to the global time range.
