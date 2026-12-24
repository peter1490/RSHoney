# reports

Reports (docs/05 §2.15): weekly SOC digest, monthly management report, vulnerability and actor
reports, rendered as queued jobs; report schedules. Status: `complete`.

## Operations

| Operation | Route | Permission | Answer |
|---|---|---|---|
| `listReports` | `GET /api/v1/reports` | `read` | page of `ReportView` (report plus the renderer's job status) |
| `createReport` | `POST /api/v1/reports` | `intel.write` | 202 `ReportView`: the report and its queued job |
| `getReport` | `GET /api/v1/reports/{id}` | `read` | `ReportView`, ETag |
| `listReportSchedules` | `GET /api/v1/report-schedules` | `read` | page of `ScheduleView`, by `next_run_at` |
| `createReportSchedule` | `POST /api/v1/report-schedules` | `intel.write` | 201 `ScheduleView` with `next_run_at` |
| `replaceReportSchedule` `deleteReportSchedule` | `/api/v1/report-schedules/{id}` | `intel.write`, `If-Match` | audited |

`schedule.rs` runs the schedules (`ReportScheduler`, run by the binary every 30 s). A run is a
record keyed by schedule and due time, claimed with a 10-minute lease, so that two processes do
not generate it twice; a dead process's run is taken over with the same report identifier. Missed
runs are not backfilled. When the report is rendered the recipients are told through the
notification receiver and `report.ready` subscriptions (at least once, same delivery id);
after 5 failed attempts the run is given up and logged. A schedule with recipients is refused
(`not_configured`, `report_delivery`) without a notification receiver. Titles and files of reports
that keep internals are left out of the notification.

Validation: the period defaults to 7, 30 or 90 days before now by kind and spans at most 400
days; `subject` is required for `vulnerability` (`[A-Za-z0-9._-]{1,64}`) and `actor` (`act_…`)
reports and refused for the others; schedules need `weekday` for weekly and `day_of_month`
(1–28) for monthly cadences, `hour_utc` 0–23, at most 50 recipients, principals only
(`user:…`, `group:…`).

**Operational security (docs/07 §5).** Unless `include_internals` is set by a caller holding
`deception.manage`, the title and subject are scrubbed of decoy addresses, sensor identities and
internal host names (`redactions` counts them) and the renderer receives the opsec snapshot to
scrub everything it writes. The refusal is audited.

**Internals at each run.** A schedule with `include_internals` is checked again every time it
runs. The platform has no directory of people, so what a person holds is what their token carried
when they last called a reports route (`report_author` record, refreshed at most hourly unless it
changes); it stands for `[api] report_standing_days` (default 30). A run whose author is unknown,
no longer holds `deception.manage`, or was not heard of within that time is scrubbed like any
other; an API key author is checked against its key (revoked, expired, roles). The audit record of
the run says why (`internals_dropped`). A person who lost the permission and never calls a reports
route again keeps the old record until it ages out.

**Who reads the result.** A report that keeps internals is read by holders of `deception.manage`
only: `getReport` refuses others, `listReports` leaves it out (the count and the pages too), the
notification carries neither title nor file, and the rendered file is recorded as restricted
(`report_restricted_object`) before the report is ready, so `downloadObject` asks for the
permission as well as `evidence.download`. A file rendered before that record existed has
none: a download of an unrecorded object looks through the reports that keep internals and
records the one that produced it. The audit record of the report names who reads it
(`readers`).

## Content

`content::gather` reads, when the report is requested: the overview's computation for the
period against the one before (activity, alerts by severity, honeytoken trips, novelty,
exposure call-outs, decoy health, fidelity), the clustering engine (actors first seen and
campaigns started in the period, an actor's profile, techniques and infrastructure), the session
store (an actor's sessions in the period), the exploit statistics and the exposure correlator
(a vulnerability's volume, stages, variants, sources and matching assets, counted, never named),
the trip store and the feeds (entries first seen in the period, live entries). A source that does
not answer is named in `unavailable`; its sections say so. Tables hold at most 200 rows, cells
300 characters. Decoy identities and the systems where tokens were seen appear only with
`include_internals`.

`render::render` passes every text through the opsec filter and lays it out: HTML (escaped, a
`Content-Security-Policy` meta that loads and runs nothing), Markdown (every character that
opens markup, links or autolinks escaped), JSON, or PDF (`pdf.rs`, `pdf-writer`: A4, standard
Helvetica in WinAnsi and, for what it lacks, a subset of DejaVu Sans (`wide.rs`, `fonts/` with
its licence); text and rules only, at most 500 pages).

## Ports

| Port | In-memory implementation | Should be implemented by |
|---|---|---|
| `Repository<Report>`, `Repository<ReportSchedule>`, `Repository<AuthorStanding>`, `Repository<RestrictedObject>` | `MemoryRepository` | the state store |
| `render::ReportRenderer` (`enqueue` → job reference, `status`) | `MemoryReportRenderer`: renders at once (`default`) or on `run_pending` (`queued`), keeps the bytes in memory | `StoredReportRenderer` (the store backend): renders on a blocking task, writes the output to the captures bucket, served by `downloadObject` |
| `sharing::opsec::OpsecInventory` | shared with the sharing module | the fleet state |

## Assumptions

- Sections of each kind follow docs/05 §2.15.
- Schedule times are UTC. Recipients are principals: the notification receiver is given their
  names and is expected to know how to reach them (no receiver was tried).

## Gaps

- No update or delete for reports.
- The content is gathered in the request (bounded reads), not by a worker.
- PDF: what DejaVu Sans lacks (CJK, emoji) and invisible characters are written as their code
  point (`<U+4E2D>`); right-to-left and shaped scripts are set left to right, unshaped. No PDF
  was opened in a viewer.
