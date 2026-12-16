# Reports (console module)

SOC digests, management reports, and reports on one vulnerability or one actor (docs/05 §2.15)
on the `reports` API module.

## Pages

| Route          | Page          | What it does                                                                                                                                                                                                                                                                                              |
| -------------- | ------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/reports`     | `ReportsPage` | Tabs `reports` and `schedules` (`tab`). Reports: kind filter (`kind`), query (`reports.q`) and sort in the URL, rendering state per report, "Produce a report". Schedules: query (`schedules.q`), cadence in words, next run, "Schedule a report". `new=<kind>&subject=` opens the report form filled in. |
| `/reports/:id` | `ReportPage`  | What the report covers (kind, subject linked to the vulnerability or actor, period, requester, schedule, internals, redactions), the rendering (state, detail, finish time, media type, size, digest; asked again every 5 s while queued or running, and on "Check again"), "Download the report".        |

## Operations

All five are used: `listReports`, `createReport` (202, queued job), `getReport`,
`listReportSchedules`, `createReportSchedule`. Rendered files are saved through `downloadObject`
by the output digest (attachment, never opened). None declares `approval_required`.

## Links in

Links (`src/app/paths.ts`): `paths.reports`, `reportSchedules`, `report(id)`, `reportSchedule(id)`,
`newReport(kind, subject?)` (an exploit or actor page: "Produce a report"); `parseNewKind` and
`parseSubject` (`catalog.ts`) read them back.

## Illustrative (mock)

`mock.ts`: weekly digests and monthly reports from two schedules, vulnerability and actor reports
on world subjects (one PDF failed with the in-memory renderer's reason, one with internals
kept), a report still rendering, a title with a hostile string. A new report goes queued →
rendering → ready (or failed for PDF) one read at a time. Validation and `next_run` mirror
`crates/rsh-api/src/modules/reports`.

## Gaps

- The contract serves no rendered content: "read as a page" is not possible; the page says so
  and offers the file. The download assumes the renderer stores its output in the object store
  under the digest (`downloadObject`); the API's README says there is no download route yet.
- No update, pause or delete of schedules; nothing runs schedules yet.
- The rendering state is not a catalog field: the list cannot be filtered on it.
